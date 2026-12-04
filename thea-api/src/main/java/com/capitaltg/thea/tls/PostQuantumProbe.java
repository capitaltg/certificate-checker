package com.capitaltg.thea.tls;

import com.capitaltg.thea.entities.PostQuantumResult;
import com.capitaltg.thea.entities.PostQuantumStatus;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;

import org.springframework.stereotype.Service;

/**
 * Checks whether a TLS endpoint supports post-quantum hybrid key exchange, without completing a
 * handshake. For each group it sends a TLS 1.3 ClientHello with no key shares; a server that
 * supports the group answers with a HelloRetryRequest naming it.
 *
 * <p>"Preferred" is the group the server picks when offered post-quantum and classic groups with
 * no key shares. Browsers send key shares up front, which can change what a server picks, so this
 * describes the server's own preference rather than any particular browser's connection.
 */
@Service
@Slf4j
public class PostQuantumProbe {

  static final List<NamedGroup> PQ_GROUPS = List.of(
      NamedGroup.X25519MLKEM768, NamedGroup.SECP256R1MLKEM768, NamedGroup.SECP384R1MLKEM1024);

  /** Offered all at once, post-quantum first, to see which group the server prefers. */
  static final List<NamedGroup> PREFERENCE_GROUPS = List.of(
      NamedGroup.X25519MLKEM768, NamedGroup.SECP256R1MLKEM768, NamedGroup.SECP384R1MLKEM1024,
      NamedGroup.X25519, NamedGroup.SECP256R1, NamedGroup.SECP384R1);

  static final int CONNECT_TIMEOUT_MILLIS = 5000;
  /** Hard limit on one probe, from connecting to reading the reply; the socket is closed then. */
  static final int PROBE_DEADLINE_MILLIS = 8000;
  /** Probes allowed at once across all requests (each check uses four). */
  static final int MAX_CONCURRENT_PROBES = 64;

  private final int connectTimeoutMillis;
  private final int probeDeadlineMillis;
  private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
  private final ScheduledThreadPoolExecutor closer = new ScheduledThreadPoolExecutor(1, r -> {
    Thread t = new Thread(r, "pq-probe-deadline");
    t.setDaemon(true);
    return t;
  });
  private final Semaphore permits = new Semaphore(MAX_CONCURRENT_PROBES);
  private final SecureRandom random = new SecureRandom();

  public PostQuantumProbe() {
    this(CONNECT_TIMEOUT_MILLIS, PROBE_DEADLINE_MILLIS);
  }

  PostQuantumProbe(int connectTimeoutMillis, int probeDeadlineMillis) {
    this.connectTimeoutMillis = connectTimeoutMillis;
    this.probeDeadlineMillis = probeDeadlineMillis;
    // Most probes finish well before their deadline; don't keep the cancelled closers queued.
    closer.setRemoveOnCancelPolicy(true);
  }

  /** How long {@link #await} waits: one probe deadline plus time to resolve the host. */
  long overallTimeoutMillis() {
    return probeDeadlineMillis + 4000L;
  }

  /** Starts probing in the background. Never throws; the future never completes exceptionally. */
  public CompletableFuture<PostQuantumResult> probeAsync(String hostAndPort) {
    try {
      InetSocketAddress address = parseAddress(hostAndPort);
      long startedAt = System.nanoTime();
      return CompletableFuture.supplyAsync(() -> run(hostAndPort, address, startedAt), executor)
          .exceptionally(e -> {
            log.warn("Post-quantum probe of {} failed", hostAndPort, e);
            return PostQuantumResult.unknown();
          });
    } catch (IllegalArgumentException e) {
      log.info("Not probing post-quantum support for unparseable host {}", hostAndPort);
    } catch (RuntimeException e) {
      log.warn("Could not start post-quantum probe of {}", hostAndPort, e);
    }
    return CompletableFuture.completedFuture(PostQuantumResult.unknown());
  }

  /** Waits for a probe started with {@link #probeAsync(String)}, giving UNKNOWN if it runs long. */
  public PostQuantumResult await(CompletableFuture<PostQuantumResult> future) {
    try {
      return future.get(overallTimeoutMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return PostQuantumResult.unknown();
    } catch (Exception e) {
      log.warn("Post-quantum probe did not finish in time", e);
      return PostQuantumResult.unknown();
    }
  }

  @PreDestroy
  void shutdown() {
    executor.shutdownNow();
    closer.shutdownNow();
  }

  private PostQuantumResult run(String hostAndPort, InetSocketAddress address, long startedAt) {
    InetAddress ip;
    try {
      // Resolve once so every probe talks to the same server.
      ip = InetAddress.getByName(address.getHostString());
    } catch (IOException e) {
      log.debug("Post-quantum probe could not resolve {}", address.getHostString());
      return PostQuantumResult.unknown();
    }
    // If resolving took so long that await() has given up, don't open connections nobody will read.
    if (TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt) > overallTimeoutMillis() - probeDeadlineMillis) {
      log.debug("Post-quantum probe of {} gave up: resolving took too long", hostAndPort);
      return PostQuantumResult.unknown();
    }
    InetSocketAddress target = new InetSocketAddress(ip, address.getPort());
    String serverName = address.getHostString();

    CompletableFuture<ServerResponse> preference = submit(target, serverName, PREFERENCE_GROUPS, true, true);
    Map<NamedGroup, CompletableFuture<ServerResponse>> perGroup = new LinkedHashMap<>();
    PQ_GROUPS.forEach(group -> perGroup.put(group, submit(target, serverName, List.of(group), false, false)));

    Map<NamedGroup, ServerResponse> responses = new LinkedHashMap<>();
    perGroup.forEach((group, future) -> responses.put(group, future.join()));
    ServerResponse preferred = preference.join();
    if (!isRetryRequest(preferred) && responses.values().stream().anyMatch(PostQuantumProbe::isRetryRequest)
        && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt)
            <= overallTimeoutMillis() - probeDeadlineMillis) {
      // A TLS 1.3 server that settled for TLS 1.2 when offered both: ask again offering only 1.3.
      ServerResponse retried = probe(target, serverName, PREFERENCE_GROUPS, true, false);
      if (isRetryRequest(retried)) {
        preferred = retried;
      }
    }
    PostQuantumResult result = summarize(preferred, responses);
    log.info("Post-quantum probe of {}: {} (groups {}, preferred {})", hostAndPort,
        result.getStatus(), result.getSupportedGroups(), result.getPreferredGroup());
    return result;
  }

  private CompletableFuture<ServerResponse> submit(InetSocketAddress target, String serverName,
      List<NamedGroup> groups, boolean offerLegacySuites, boolean offerTls12) {
    return CompletableFuture.supplyAsync(() -> probe(target, serverName, groups, offerLegacySuites, offerTls12),
        executor).exceptionally(e -> null);
  }

  /**
   * Sends one ClientHello and returns the validated reply, or null if there was no answer in time
   * (connect failure, timeout or too many probes running).
   */
  ServerResponse probe(InetSocketAddress target, String serverName, List<NamedGroup> groups,
      boolean offerLegacySuites, boolean offerTls12) {
    long start = System.nanoTime();
    try {
      if (!permits.tryAcquire(connectTimeoutMillis, TimeUnit.MILLISECONDS)) {
        log.warn("Too many post-quantum probes running; skipping one for {}", target);
        return null;
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return null;
    }

    try {
      byte[] clientRandom = new byte[32];
      byte[] sessionId = new byte[32];
      random.nextBytes(clientRandom);
      random.nextBytes(sessionId);
      byte[] clientHello = ClientHelloBuilder.build(serverName, groups, clientRandom, sessionId, offerLegacySuites,
          offerTls12);

      try (Socket socket = new Socket()) {
        long remaining = probeDeadlineMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        ScheduledFuture<?> deadline = closer.schedule(() -> closeQuietly(socket), Math.max(remaining, 1),
            TimeUnit.MILLISECONDS);
        try {
          socket.connect(target, connectTimeoutMillis);
          socket.setSoTimeout(probeDeadlineMillis);
          OutputStream out = socket.getOutputStream();
          out.write(clientHello);
          out.flush();
          ServerResponse response = ServerResponseParser.parse(socket.getInputStream());
          return validate(response, groups, sessionId, offerLegacySuites);
        } finally {
          deadline.cancel(false);
        }
      }
    } catch (IOException e) {
      // Connect failure, timeout, reset, or closed at the deadline: no definite answer.
      log.debug("Post-quantum probe of {} got no answer: {}", target, e.toString());
      return null;
    } catch (RuntimeException e) {
      log.warn("Post-quantum probe of {} failed", target, e);
      return null;
    } finally {
      permits.release();
    }
  }

  /**
   * Checks a reply against what we offered (RFC 8446, 4.1.4). Anything that does not match is
   * turned into UNEXPECTED, so it never counts as evidence either way.
   */
  static ServerResponse validate(ServerResponse response, List<NamedGroup> offered, byte[] sessionId,
      boolean offeredLegacySuites) {
    switch (response.kind()) {
      case HELLO_RETRY_REQUEST -> {
        boolean valid = Arrays.equals(response.sessionIdEcho(), sessionId)
            && response.negotiatedTls13()
            && contains(ClientHelloBuilder.TLS13_CIPHER_SUITES, response.cipherSuite())
            && response.selectedGroup() != null
            && offered.stream().anyMatch(g -> g.code() == response.selectedGroup());
        return valid ? response : ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
      }
      case SERVER_HELLO -> {
        // Without key shares a TLS 1.3 server must ask again, so only a pre-1.3 ServerHello
        // for a suite we offered makes sense here.
        boolean valid = response.selectedVersion() == null
            && offeredLegacySuites
            && contains(ClientHelloBuilder.LEGACY_CIPHER_SUITES, response.cipherSuite());
        return valid ? response : ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
      }
      default -> {
        return response;
      }
    }
  }

  /**
   * Combines the probe replies into one result. A reply that is null, CLOSED or UNEXPECTED is not
   * evidence either way; only HelloRetryRequests, alerts and pre-1.3 ServerHellos count. A
   * close_notify counts as a refusal only from a server that answered the preference probe.
   *
   * @param preference reply to the ClientHello offering {@link #PREFERENCE_GROUPS}
   * @param perGroup   reply to each single-group ClientHello
   */
  static PostQuantumResult summarize(ServerResponse preference, Map<NamedGroup, ServerResponse> perGroup) {
    Integer preferredCode = isRetryRequest(preference) ? preference.selectedGroup() : null;
    String preferredGroup = preferredCode == null ? null : NamedGroup.nameOf(preferredCode);

    List<String> supported = PQ_GROUPS.stream()
        .filter(group -> isRetryRequest(perGroup.get(group)) || Objects.equals(preferredCode, group.code()))
        .map(NamedGroup::ianaName)
        .collect(Collectors.toCollection(ArrayList::new));

    List<ServerResponse> all = new ArrayList<>(perGroup.values());
    all.add(preference);
    Boolean tls13Supported;
    if (all.stream().anyMatch(PostQuantumProbe::isRetryRequest)) {
      tls13Supported = true;
    } else if (isPreTls13ServerHello(preference) || isAlert(preference, ServerResponse.ALERT_PROTOCOL_VERSION)) {
      tls13Supported = false;
    } else {
      tls13Supported = null;
    }

    PostQuantumStatus status;
    if (preferredCode != null) {
      if (NamedGroup.isPostQuantum(preferredCode)) {
        status = PostQuantumStatus.READY;
      } else if (!supported.isEmpty()) {
        status = PostQuantumStatus.PARTIAL;
      } else if (perGroup.values().stream().allMatch(PostQuantumProbe::isRefusalFromAnsweringServer)) {
        status = PostQuantumStatus.NOT_READY;
      } else {
        status = PostQuantumStatus.UNKNOWN;
      }
    } else if (Boolean.FALSE.equals(tls13Supported)) {
      status = PostQuantumStatus.NOT_READY;
    } else if (isRefusal(preference) && supported.isEmpty()
        && perGroup.values().stream().allMatch(PostQuantumProbe::isRefusal)) {
      // It turned down every offer, including one with every post-quantum group.
      status = PostQuantumStatus.NOT_READY;
    } else {
      status = PostQuantumStatus.UNKNOWN;
    }

    return new PostQuantumResult(status, tls13Supported, supported, preferredGroup);
  }

  private static boolean isRetryRequest(ServerResponse response) {
    return response != null && response.kind() == ServerResponse.Kind.HELLO_RETRY_REQUEST;
  }

  private static boolean isPreTls13ServerHello(ServerResponse response) {
    return response != null && response.kind() == ServerResponse.Kind.SERVER_HELLO;
  }

  private static boolean isAlert(ServerResponse response, int description) {
    return response != null && response.kind() == ServerResponse.Kind.ALERT
        && Objects.equals(response.alertDescription(), description);
  }

  /**
   * A definite "no" to what was offered: a fatal alert saying we had nothing in common, or settling
   * on an older TLS version. Other alerts (e.g. illegal_parameter) may just mean the server
   * disliked our unusual ClientHello, so they prove nothing.
   */
  private static boolean isRefusal(ServerResponse response) {
    if (response == null) {
      return false;
    }
    return response.kind() == ServerResponse.Kind.SERVER_HELLO
        || isAlert(response, ServerResponse.ALERT_HANDSHAKE_FAILURE)
        || isAlert(response, ServerResponse.ALERT_PROTOCOL_VERSION)
        || isAlert(response, ServerResponse.ALERT_INSUFFICIENT_SECURITY);
  }

  /**
   * A refusal from a server that just answered the same probe with a valid HelloRetryRequest. Then
   * an orderly close_notify only when offered a post-quantum group is that server saying no, not a
   * network problem; an EOF or reset still proves nothing.
   */
  private static boolean isRefusalFromAnsweringServer(ServerResponse response) {
    return isRefusal(response) || (response != null && response.kind() == ServerResponse.Kind.CLOSE_NOTIFY);
  }

  private static boolean contains(int[] values, Integer value) {
    return value != null && Arrays.stream(values).anyMatch(v -> v == value);
  }

  private static void closeQuietly(Socket socket) {
    try {
      socket.close();
    } catch (IOException ignored) {
      // nothing to do
    }
  }

  /** Parses "host", "host:port" or "[v6]:port" the same way the certificate check's https URL does. */
  static InetSocketAddress parseAddress(String hostAndPort) {
    if (hostAndPort == null || hostAndPort.isBlank()) {
      throw new IllegalArgumentException("empty host");
    }
    URI uri;
    try {
      uri = new URI("https://" + hostAndPort.trim());
    } catch (Exception e) {
      throw new IllegalArgumentException(e);
    }
    String host = uri.getHost();
    int port = uri.getPort();
    if (host == null && uri.getRawAuthority() != null && !uri.getRawAuthority().contains("@")) {
      // URI rejects some names the certificate check's URL accepts, e.g. with an underscore.
      String authority = uri.getRawAuthority();
      int colon = authority.lastIndexOf(':');
      host = colon < 0 ? authority : authority.substring(0, colon);
      try {
        port = colon < 0 ? -1 : Integer.parseInt(authority.substring(colon + 1));
      } catch (NumberFormatException e) {
        throw new IllegalArgumentException("bad port in " + hostAndPort, e);
      }
    }
    if (host == null || host.isEmpty()) {
      throw new IllegalArgumentException("no host in " + hostAndPort);
    }
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.substring(1, host.length() - 1);
    }
    if (port == -1) {
      port = 443;
    } else if (port < 1 || port > 65535) {
      throw new IllegalArgumentException("bad port in " + hostAndPort);
    }
    return InetSocketAddress.createUnresolved(host, port);
  }
}
