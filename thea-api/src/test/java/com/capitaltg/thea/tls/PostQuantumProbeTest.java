package com.capitaltg.thea.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.capitaltg.thea.entities.PostQuantumResult;
import com.capitaltg.thea.entities.PostQuantumStatus;
import com.capitaltg.thea.tls.ServerResponse.Kind;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class PostQuantumProbeTest {

  private static final ServerResponse HANDSHAKE_FAILURE = ServerResponse.alert(ServerResponse.ALERT_HANDSHAKE_FAILURE);
  private static final ServerResponse PROTOCOL_VERSION = ServerResponse.alert(ServerResponse.ALERT_PROTOCOL_VERSION);
  private static final ServerResponse TLS12_HELLO =
      new ServerResponse(Kind.SERVER_HELLO, null, null, null, new byte[0], 0xC02F);
  private static final ServerResponse CLOSED = ServerResponse.of(Kind.CLOSED);
  private static final ServerResponse CLOSE_NOTIFY = ServerResponse.of(Kind.CLOSE_NOTIFY);
  private static final ServerResponse UNEXPECTED = ServerResponse.of(Kind.UNEXPECTED);
  private static final ServerResponse TIMEOUT = null;

  private final PostQuantumProbe probe = new PostQuantumProbe(2000, 3000);

  @AfterEach
  void tearDown() {
    probe.shutdown();
  }

  // --- summarize -------------------------------------------------------------------------------

  @Test
  void readyWhenServerPicksPostQuantumGroup() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519MLKEM768),
        perGroup(hrr(NamedGroup.X25519MLKEM768), HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.READY);
    assertThat(result.getTls13Supported()).isTrue();
    assertThat(result.getSupportedGroups()).containsExactly("X25519MLKEM768");
    assertThat(result.getPreferredGroup()).isEqualTo("X25519MLKEM768");
  }

  @Test
  void listsEverySupportedGroupInOrder() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519MLKEM768),
        perGroup(hrr(NamedGroup.X25519MLKEM768), hrr(NamedGroup.SECP256R1MLKEM768), hrr(NamedGroup.SECP384R1MLKEM1024)));
    assertThat(result.getSupportedGroups())
        .containsExactly("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024");
  }

  @Test
  void readyFromPreferenceProbeAloneWhenGroupProbesTimeOut() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519MLKEM768),
        perGroup(TIMEOUT, TIMEOUT, TIMEOUT));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.READY);
    assertThat(result.getSupportedGroups()).containsExactly("X25519MLKEM768");
  }

  @Test
  void partialWhenServerSupportsPostQuantumButPrefersClassic() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(hrr(NamedGroup.X25519MLKEM768), HANDSHAKE_FAILURE, TIMEOUT));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.PARTIAL);
    assertThat(result.getPreferredGroup()).isEqualTo("x25519");
    assertThat(result.getSupportedGroups()).containsExactly("X25519MLKEM768");
  }

  @Test
  void notReadyWhenTls13ServerRefusesEveryPostQuantumGroup() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(HANDSHAKE_FAILURE, HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    assertThat(result.getTls13Supported()).isTrue();
    assertThat(result.getSupportedGroups()).isEmpty();
  }

  @Test
  void notReadyWithoutTls13WhenServerAnswersWithTls12() {
    PostQuantumResult result = PostQuantumProbe.summarize(TLS12_HELLO,
        perGroup(HANDSHAKE_FAILURE, HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    assertThat(result.getTls13Supported()).isFalse();
    assertThat(result.getPreferredGroup()).isNull();
  }

  @Test
  void notReadyWithoutTls13EvenIfGroupProbesTimeOut() {
    PostQuantumResult result = PostQuantumProbe.summarize(PROTOCOL_VERSION, perGroup(TIMEOUT, CLOSED, TIMEOUT));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    assertThat(result.getTls13Supported()).isFalse();
  }

  @Test
  void notReadyButTls13UnknownWhenEverythingIsRefusedWithHandshakeFailure() {
    PostQuantumResult result = PostQuantumProbe.summarize(HANDSHAKE_FAILURE,
        perGroup(HANDSHAKE_FAILURE, HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    assertThat(result.getTls13Supported()).isNull();
  }

  @Test
  void unknownWhenServerRejectsOurHelloWithOtherAlerts() {
    ServerResponse illegalParameter = ServerResponse.alert(ServerResponse.ALERT_ILLEGAL_PARAMETER);
    PostQuantumResult result = PostQuantumProbe.summarize(illegalParameter,
        perGroup(illegalParameter, illegalParameter, illegalParameter));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(illegalParameter, HANDSHAKE_FAILURE, HANDSHAKE_FAILURE)).getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownWhenOnlyThePreferenceProbeWasRefused() {
    PostQuantumResult result = PostQuantumProbe.summarize(HANDSHAKE_FAILURE, perGroup(TIMEOUT, CLOSED, TIMEOUT));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownWhenEverythingTimesOut() {
    PostQuantumResult result = PostQuantumProbe.summarize(TIMEOUT, perGroup(TIMEOUT, TIMEOUT, TIMEOUT));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(result.getTls13Supported()).isNull();
  }

  @Test
  void unknownWhenConnectionsAreReset() {
    // e.g. a per-IP connection limit resetting the extra connections
    PostQuantumResult result = PostQuantumProbe.summarize(CLOSED, perGroup(CLOSED, CLOSED, CLOSED));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(result.getTls13Supported()).isNull();
  }

  @Test
  void unknownForNonTlsReplies() {
    PostQuantumResult result = PostQuantumProbe.summarize(UNEXPECTED, perGroup(UNEXPECTED, UNEXPECTED, UNEXPECTED));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownWhenGroupProbesAreInconclusiveOnAClassicTls13Server() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(CLOSED, HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(result.getTls13Supported()).isTrue();
  }

  @Test
  void notReadyWhenAnsweringServerClosesOnEveryPostQuantumGroup() {
    // certcheckerapp.com (AWS): a valid HRR for x25519, close_notify for each post-quantum group
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(CLOSE_NOTIFY, CLOSE_NOTIFY, CLOSE_NOTIFY));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    assertThat(result.getTls13Supported()).isTrue();
    assertThat(result.getPreferredGroup()).isEqualTo("x25519");
  }

  @Test
  void closeNotifyIsNotARefusalWithoutAnAnsweredPreferenceProbe() {
    assertThat(PostQuantumProbe.summarize(TIMEOUT, perGroup(CLOSE_NOTIFY, CLOSE_NOTIFY, CLOSE_NOTIFY)).getStatus())
        .isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(PostQuantumProbe.summarize(CLOSE_NOTIFY, perGroup(CLOSE_NOTIFY, CLOSE_NOTIFY, CLOSE_NOTIFY)).getStatus())
        .isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownWhenAGroupProbeIsCutOffWithoutCloseNotify() {
    PostQuantumResult result = PostQuantumProbe.summarize(hrr(NamedGroup.X25519),
        perGroup(CLOSE_NOTIFY, CLOSED, CLOSE_NOTIFY));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownWhenPreferenceProbeTimesOutEvenIfAGroupIsSupported() {
    PostQuantumResult result = PostQuantumProbe.summarize(TIMEOUT,
        perGroup(hrr(NamedGroup.X25519MLKEM768), HANDSHAKE_FAILURE, HANDSHAKE_FAILURE));
    assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(result.getSupportedGroups()).containsExactly("X25519MLKEM768");
    assertThat(result.getPreferredGroup()).isNull();
    assertThat(result.getTls13Supported()).isTrue();
  }

  // --- validate --------------------------------------------------------------------------------

  @Test
  void acceptsMatchingHelloRetryRequest() {
    byte[] sid = sessionId(1);
    ServerResponse hrr = new ServerResponse(Kind.HELLO_RETRY_REQUEST, 0x11EC, 0x0304, null, sid, 0x1301);
    assertThat(PostQuantumProbe.validate(hrr, List.of(NamedGroup.X25519MLKEM768), sid, false)).isSameAs(hrr);
  }

  @Test
  void rejectsHelloRetryRequestsThatDoNotMatchTheOffer() {
    byte[] sid = sessionId(1);
    List<NamedGroup> offered = List.of(NamedGroup.X25519MLKEM768);
    List<ServerResponse> invalid = List.of(
        new ServerResponse(Kind.HELLO_RETRY_REQUEST, 0x11EC, 0x0304, null, sessionId(2), 0x1301),  // session id
        new ServerResponse(Kind.HELLO_RETRY_REQUEST, 0x001D, 0x0304, null, sid, 0x1301),           // group
        new ServerResponse(Kind.HELLO_RETRY_REQUEST, 0x11EC, null, null, sid, 0x1301),             // no version
        new ServerResponse(Kind.HELLO_RETRY_REQUEST, 0x11EC, 0x0304, null, sid, 0xC02F),           // suite
        new ServerResponse(Kind.HELLO_RETRY_REQUEST, null, 0x0304, null, sid, 0x1301));            // no group
    for (ServerResponse response : invalid) {
      assertThat(PostQuantumProbe.validate(response, offered, sid, false).kind()).isEqualTo(Kind.UNEXPECTED);
    }
  }

  @Test
  void acceptsTls12ServerHelloOnlyForLegacySuitesWeOffered() {
    byte[] sid = sessionId(1);
    List<NamedGroup> offered = PostQuantumProbe.PREFERENCE_GROUPS;
    assertThat(PostQuantumProbe.validate(TLS12_HELLO, offered, sid, true).kind()).isEqualTo(Kind.SERVER_HELLO);
    assertThat(PostQuantumProbe.validate(TLS12_HELLO, offered, sid, false).kind()).isEqualTo(Kind.UNEXPECTED);
    ServerResponse tls13Hello = new ServerResponse(Kind.SERVER_HELLO, 0x001D, 0x0304, null, sid, 0x1301);
    assertThat(PostQuantumProbe.validate(tls13Hello, offered, sid, true).kind()).isEqualTo(Kind.UNEXPECTED);
  }

  // --- parseAddress ----------------------------------------------------------------------------

  @Test
  void parsesHostAndPort() {
    assertThat(PostQuantumProbe.parseAddress("example.com")).isEqualTo(InetSocketAddress.createUnresolved("example.com", 443));
    assertThat(PostQuantumProbe.parseAddress(" tls-v1-2.badssl.com:1012 "))
        .isEqualTo(InetSocketAddress.createUnresolved("tls-v1-2.badssl.com", 1012));
    assertThat(PostQuantumProbe.parseAddress("[2001:db8::1]:8443"))
        .isEqualTo(InetSocketAddress.createUnresolved("2001:db8::1", 8443));
    // URI has no host for these, but the certificate check's URL accepts them
    assertThat(PostQuantumProbe.parseAddress("my_host.example.com"))
        .isEqualTo(InetSocketAddress.createUnresolved("my_host.example.com", 443));
    assertThat(PostQuantumProbe.parseAddress("my_host.example.com:8443"))
        .isEqualTo(InetSocketAddress.createUnresolved("my_host.example.com", 8443));
    assertThatThrownBy(() -> PostQuantumProbe.parseAddress("my_host.example.com:x"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PostQuantumProbe.parseAddress("")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PostQuantumProbe.parseAddress("bad host")).isInstanceOf(IllegalArgumentException.class);
  }

  // --- against local servers -------------------------------------------------------------------

  @Test
  void readyAgainstServerThatPicksTheFirstOfferedGroup() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> Fixtures.helloRetryRequest(sid, 0x1301, groups.get(0)))) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.READY);
      assertThat(result.getSupportedGroups()).containsExactly("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024");
      assertThat(result.getPreferredGroup()).isEqualTo("X25519MLKEM768");
    }
  }

  @Test
  void partialAgainstServerThatPrefersX25519() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> Fixtures.helloRetryRequest(sid, 0x1301,
        groups.contains(0x001D) ? 0x001D : groups.get(0)))) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.PARTIAL);
      assertThat(result.getPreferredGroup()).isEqualTo("x25519");
    }
  }

  @Test
  void ignoresReplayedHelloRetryRequestWithWrongSessionId() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> Fixtures.CLOUDFLARE_HRR_X25519MLKEM768)) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
      assertThat(result.getSupportedGroups()).isEmpty();
    }
  }

  @Test
  void notReadyAgainstTls12OnlyServer() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> Fixtures.BADSSL_TLS12_SERVER_HELLO)) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
      assertThat(result.getTls13Supported()).isFalse();
    }
  }

  @Test
  void notReadyAgainstTls12ServerThatHangsUpUnlessOfferedTls12() throws Exception {
    // like cisco.com: no alert, it just drops a ClientHello that only lists TLS 1.3
    try (FakeServer server = FakeServer.replying(hello -> hello.versions.contains(0x0303)
        ? Fixtures.BADSSL_TLS12_SERVER_HELLO : null)) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
      assertThat(result.getTls13Supported()).isFalse();
    }
  }

  @Test
  void asksAgainWithOnlyTls13WhenATls13ServerSettlesForTls12() throws Exception {
    // offered both versions, it picks 1.2, though it answers 1.3-only offers with a retry request
    try (FakeServer server = FakeServer.replying(hello -> hello.versions.contains(0x0303)
        ? Fixtures.BADSSL_TLS12_SERVER_HELLO : Fixtures.helloRetryRequest(hello.sessionId, 0x1301, hello.groups.get(0)))) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.READY);
      assertThat(result.getTls13Supported()).isTrue();
      assertThat(result.getPreferredGroup()).isEqualTo("X25519MLKEM768");
    }
  }

  @Test
  void notReadyAgainstServerThatClosesOnPostQuantumOffers() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> groups.contains(0x001D)
        ? Fixtures.helloRetryRequest(sid, 0x1301, 0x001D)
        : Fixtures.CLOSE_NOTIFY_ALERT)) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
      assertThat(result.getPreferredGroup()).isEqualTo("x25519");
      assertThat(result.getSupportedGroups()).isEmpty();
    }
  }

  @Test
  void notReadyAgainstServerThatAlwaysSendsHandshakeFailure() throws Exception {
    try (FakeServer server = FakeServer.replying((sid, groups) -> Fixtures.HANDSHAKE_FAILURE_ALERT)) {
      assertThat(probeLocal(server).getStatus()).isEqualTo(PostQuantumStatus.NOT_READY);
    }
  }

  @Test
  void unknownAgainstServerThatResetsConnections() throws Exception {
    try (FakeServer server = FakeServer.replying(hello -> null)) {
      PostQuantumResult result = probeLocal(server);
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
      assertThat(result.getTls13Supported()).isNull();
    }
  }

  @Test
  void givesUpOnATarpitAtTheDeadline() throws Exception {
    PostQuantumProbe fast = new PostQuantumProbe(500, 1000);
    try (FakeServer server = FakeServer.dripping()) {
      long start = System.nanoTime();
      PostQuantumResult result = fast.await(fast.probeAsync("127.0.0.1:" + server.port()));
      long elapsedMillis = (System.nanoTime() - start) / 1_000_000;
      assertThat(result.getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
      assertThat(elapsedMillis).isLessThan(3000);
      // The deadline closed the probe sockets rather than leaving them reading.
      server.awaitAllClosed(2000);
    } finally {
      fast.shutdown();
    }
  }

  @Test
  void unknownWhenNothingIsListening() throws Exception {
    int port;
    try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      port = socket.getLocalPort();
    }
    assertThat(probe.await(probe.probeAsync("127.0.0.1:" + port)).getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  @Test
  void unknownForUnparseableHost() {
    assertThat(probe.await(probe.probeAsync("not a host")).getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(probe.await(probe.probeAsync(null)).getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
  }

  // --- helpers ---------------------------------------------------------------------------------

  private PostQuantumResult probeLocal(FakeServer server) {
    return probe.await(probe.probeAsync("127.0.0.1:" + server.port()));
  }

  private static ServerResponse hrr(NamedGroup group) {
    return new ServerResponse(Kind.HELLO_RETRY_REQUEST, group.code(), 0x0304, null, new byte[32], 0x1301);
  }

  private static byte[] sessionId(int fill) {
    byte[] sid = new byte[32];
    java.util.Arrays.fill(sid, (byte) fill);
    return sid;
  }

  private static Map<NamedGroup, ServerResponse> perGroup(ServerResponse x25519Mlkem768,
      ServerResponse secp256r1Mlkem768, ServerResponse secp384r1Mlkem1024) {
    Map<NamedGroup, ServerResponse> map = new LinkedHashMap<>();
    map.put(NamedGroup.X25519MLKEM768, x25519Mlkem768);
    map.put(NamedGroup.SECP256R1MLKEM768, secp256r1Mlkem768);
    map.put(NamedGroup.SECP384R1MLKEM1024, secp384r1Mlkem1024);
    return map;
  }

  /** A loopback server that reads each ClientHello and answers it. */
  private static final class FakeServer implements AutoCloseable {
    private final ServerSocket socket;
    private final List<Socket> clients = new ArrayList<>();

    /** @param reply builds the reply from the ClientHello's session id and groups; null resets */
    static FakeServer replying(BiFunction<byte[], List<Integer>, byte[]> reply) throws IOException {
      return replying(hello -> reply == null ? null : reply.apply(hello.sessionId, hello.groups));
    }

    /** @param reply builds the reply from the ClientHello; a null reply resets */
    static FakeServer replying(java.util.function.Function<ClientHello, byte[]> reply) throws IOException {
      return new FakeServer(client -> {
        ClientHello hello = ClientHello.read(client.getInputStream());
        byte[] answer = reply.apply(hello);
        if (answer == null) {
          client.setSoLinger(true, 0);  // close with RST
          return;
        }
        OutputStream out = client.getOutputStream();
        out.write(answer);
        out.flush();
      });
    }

    /** Sends one byte of a valid-looking record header, then one more every 200 ms. */
    static FakeServer dripping() throws IOException {
      return new FakeServer(client -> {
        ClientHello.read(client.getInputStream());
        OutputStream out = client.getOutputStream();
        out.write(new byte[]{0x16, 0x03, 0x03, 0x40, 0x00});
        for (int i = 0; i < 1000; i++) {
          out.write(0);
          out.flush();
          Thread.sleep(200);
        }
      });
    }

    interface Handler {
      void handle(Socket client) throws Exception;
    }

    private FakeServer(Handler handler) throws IOException {
      socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
      Thread.ofVirtual().start(() -> {
        while (!socket.isClosed()) {
          try {
            Socket client = socket.accept();
            synchronized (clients) {
              clients.add(client);
            }
            Thread.ofVirtual().start(() -> {
              try (client) {
                handler.handle(client);
              } catch (Exception ignored) {
                // the probe hung up
              }
            });
          } catch (IOException e) {
            return;
          }
        }
      });
    }

    int port() {
      return socket.getLocalPort();
    }

    void awaitAllClosed(long millis) throws InterruptedException {
      long end = System.currentTimeMillis() + millis;
      while (System.currentTimeMillis() < end) {
        synchronized (clients) {
          if (!clients.isEmpty() && clients.stream().allMatch(Socket::isClosed)) {
            return;
          }
        }
        Thread.sleep(50);
      }
      throw new AssertionError("probe connections still open");
    }

    @Override
    public void close() throws IOException {
      socket.close();
      synchronized (clients) {
        for (Socket client : clients) {
          client.close();
        }
      }
    }
  }

  /** Just enough ClientHello parsing for the fake server. */
  private record ClientHello(byte[] sessionId, List<Integer> groups, List<Integer> versions) {
    static ClientHello read(InputStream in) throws IOException {
      byte[] header = in.readNBytes(5);
      int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
      ByteBuffer buf = ByteBuffer.wrap(in.readNBytes(length));
      buf.position(4 + 2 + 32);
      byte[] sessionId = new byte[buf.get() & 0xFF];
      buf.get(sessionId);
      int suitesLength = buf.getShort() & 0xFFFF;
      buf.position(buf.position() + suitesLength);
      int compressionLength = buf.get() & 0xFF;
      buf.position(buf.position() + compressionLength);
      int extensionsLength = buf.getShort() & 0xFFFF;
      int end = buf.position() + extensionsLength;
      List<Integer> groups = new ArrayList<>();
      List<Integer> versions = new ArrayList<>();
      while (buf.position() < end) {
        int type = buf.getShort() & 0xFFFF;
        int extLength = buf.getShort() & 0xFFFF;
        if (type == 0x000A) {
          int count = (buf.getShort() & 0xFFFF) / 2;
          for (int i = 0; i < count; i++) {
            groups.add(buf.getShort() & 0xFFFF);
          }
        } else if (type == 0x002B) {
          int count = (buf.get() & 0xFF) / 2;
          for (int i = 0; i < count; i++) {
            versions.add(buf.getShort() & 0xFFFF);
          }
        } else {
          buf.position(buf.position() + extLength);
        }
      }
      return new ClientHello(sessionId, groups, versions);
    }
  }
}
