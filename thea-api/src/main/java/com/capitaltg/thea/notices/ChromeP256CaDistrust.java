package com.capitaltg.thea.notices;

import com.capitaltg.thea.certificates.TrustAnchorManager;
import com.capitaltg.thea.entities.Certificate;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Chrome announced on December 3, 2026 that from March 15, 2027 it intends to stop trusting
 * certificates that chain to a CA with an ECDSA P-256 key. Only publicly trusted chains are
 * flagged, and only the CAs on paths from the server's certificate to a root count: the root is
 * looked up in the trust store when the server leaves it out.
 */
public final class ChromeP256CaDistrust {

  public static final String CODE = "CHROME_P256_CA_DISTRUST";
  public static final String LINK = "https://blog.google/security/keeping-https-connections-safe-in-chrome/";
  private static final int MAX_PATH_LENGTH = 10;

  private ChromeP256CaDistrust() {
  }

  public static Optional<ChainNotice> check(List<Certificate> certificates) {
    return check(certificates, TrustAnchorManager.singleton()::findTrustedAnchor);
  }

  /**
   * Whether the CAs could be checked at all: true when the chain leads to a trusted root, whatever
   * else is wrong with it, and every EC key on the way could be read. When false, a missing notice
   * says nothing.
   */
  public static boolean canCheck(List<Certificate> certificates) {
    return canCheck(certificates, TrustAnchorManager.singleton()::findTrustedAnchor);
  }

  static boolean canCheck(List<Certificate> certificates, Function<String, Optional<Certificate>> trustAnchors) {
    if (isEmpty(certificates)) {
      return false;
    }
    List<Certificate> issuers = trustedIssuers(certificates, trustAnchors);
    return !issuers.isEmpty() && issuers.stream()
        .noneMatch(issuer -> "ECPublicKey".equals(issuer.getKeyType()) && issuer.getKeyCurve() == null);
  }

  /**
   * @param certificates the chain as the server sent it, its own certificate first
   * @param trustAnchors finds a trust anchor by subject key identifier
   */
  public static Optional<ChainNotice> check(List<Certificate> certificates,
      Function<String, Optional<Certificate>> trustAnchors) {
    if (isEmpty(certificates)) {
      return Optional.empty();
    }
    // Everything above the server's certificate acts as a CA, whatever its basic constraints say.
    List<String> affected = trustedIssuers(certificates, trustAnchors).stream()
        .filter(certificate -> Certificate.CURVE_P256.equals(certificate.getKeyCurve()))
        .map(ChromeP256CaDistrust::name)
        .distinct()
        .toList();
    if (affected.isEmpty()) {
      return Optional.empty();
    }
    String message = "Chrome plans to stop trusting this chain on March 15, 2027 because " + join(affected)
        + (affected.size() == 1 ? " uses" : " use") + " an ECDSA P-256 key. Replace the certificate with one"
        + " from a CA that does not use a P-256 key.";
    return Optional.of(new ChainNotice(CODE, message, LINK));
  }

  /** True when the server's certificate has a path to a trust anchor in the trust store. */
  public static boolean reachesTrustAnchor(List<Certificate> certificates) {
    return !isEmpty(certificates)
        && !trustedIssuers(certificates, TrustAnchorManager.singleton()::findTrustedAnchor).isEmpty();
  }

  /**
   * The CAs on every path from the server's certificate to a trust anchor, following each
   * certificate's authority key identifier. A browser may build any of these paths (e.g. through a
   * cross-signed CA), so all of them count. Empty if no path reaches a trust anchor, e.g. a private
   * or broken chain. Certificates without key identifiers end a path, so they can only cause a
   * missed notice.
   */
  static List<Certificate> trustedIssuers(List<Certificate> certificates,
      Function<String, Optional<Certificate>> trustAnchors) {
    Set<Certificate> issuers = new LinkedHashSet<>();
    walk(serverCertificate(certificates), certificates, trustAnchors, new ArrayList<>(), issuers);
    return List.copyOf(issuers);
  }

  /**
   * The server's own certificate: the first one that is not a CA, or failing that (e.g. a leaf
   * marked as a CA) one that issued none of the others. Stored chains don't keep their order, so
   * the first certificate may be an intermediate.
   */
  private static Certificate serverCertificate(List<Certificate> certificates) {
    List<Certificate> present = certificates.stream().filter(Objects::nonNull).toList();
    Set<String> issuerKeys = present.stream()
        .filter(certificate -> !Objects.equals(certificate.getAuthorityKeyIdentifier(),
            certificate.getSubjectKeyIdentifier()))
        .map(Certificate::getAuthorityKeyIdentifier)
        .filter(Objects::nonNull)
        .collect(Collectors.toSet());
    return present.stream()
        .filter(certificate -> !certificate.isCertificateAuthority())
        .findFirst()
        .or(() -> present.stream()
            .filter(certificate -> !issuerKeys.contains(certificate.getSubjectKeyIdentifier()))
            .findFirst())
        .orElse(present.get(0));
  }

  /** Adds the CAs of every path from {@code current} that reaches a trust anchor. */
  private static boolean walk(Certificate current, List<Certificate> certificates,
      Function<String, Optional<Certificate>> trustAnchors, List<Certificate> path, Set<Certificate> issuers) {
    String issuerKey = current.getAuthorityKeyIdentifier();
    if (issuerKey == null || path.size() >= MAX_PATH_LENGTH) {
      return false;
    }
    Optional<Certificate> anchor = trustAnchors.apply(issuerKey);
    if (anchor.isPresent()) {
      // The trust store's copy of the root; any copy the server sent has the same key.
      issuers.addAll(path);
      issuers.add(anchor.get());
      return true;
    }
    if (issuerKey.equals(current.getSubjectKeyIdentifier())) {
      return false; // self-signed and not a trust anchor
    }
    // Cross-signed CAs share a key identifier, so follow each one the server sent.
    boolean reached = false;
    for (Certificate issuer : certificates) {
      if (issuer != null && issuer != current && issuerKey.equals(issuer.getSubjectKeyIdentifier())
          && !path.contains(issuer)) {
        path.add(issuer);
        reached |= walk(issuer, certificates, trustAnchors, path, issuers);
        path.remove(path.size() - 1);
      }
    }
    return reached;
  }

  private static boolean isEmpty(List<Certificate> certificates) {
    return certificates == null || certificates.stream().allMatch(Objects::isNull);
  }

  private static String join(List<String> names) {
    if (names.size() == 1) {
      return names.get(0);
    }
    return String.join(", ", names.subList(0, names.size() - 1)) + " and " + names.get(names.size() - 1);
  }

  private static String name(Certificate certificate) {
    return certificate.getCommonName() != null ? certificate.getCommonName() : certificate.getSubjectDn();
  }
}
