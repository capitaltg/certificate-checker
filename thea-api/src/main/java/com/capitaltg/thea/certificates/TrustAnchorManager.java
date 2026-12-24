package com.capitaltg.thea.certificates;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.util.CertificateUtil;

import lombok.extern.slf4j.Slf4j;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;

import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.springframework.stereotype.Component;

@Component
@Slf4j
public class TrustAnchorManager {

  private static final TrustAnchorManager TRUST_ANCHOR_MANAGER = new TrustAnchorManager();
  public List<String> subjectKeyIdentifiers;
  private volatile Map<String, Certificate> anchorsBySki;

  public static TrustAnchorManager singleton() {
    return TRUST_ANCHOR_MANAGER;
  }

  TrustAnchorManager() {
    try {
    subjectKeyIdentifiers = getAllTrustedAnchors()
      .stream()
      .map(certificate -> CertificateUtil.getSubjectKeyIdentifier(certificate))
      // A root without one must not match certificates that lack an identifier.
      .filter(Objects::nonNull)
      .collect(Collectors.toList());
    } catch (Exception e) {
      log.error("Failed to initialize", e);
    }
  }

  public boolean isTrustedAnchor(String subjectKeyIdentifier) {
    return subjectKeyIdentifiers.contains(subjectKeyIdentifier);
  }

  /** The trust anchor with this subject key identifier, e.g. to find a root a server did not send. */
  public Optional<Certificate> findTrustedAnchor(String subjectKeyIdentifier) {
    if (subjectKeyIdentifier == null) {
      return Optional.empty();
    }
    Map<String, Certificate> anchors = anchorsBySki;
    if (anchors == null) {
      anchors = loadAnchorsBySki();
      anchorsBySki = anchors;
    }
    return Optional.ofNullable(anchors.get(subjectKeyIdentifier));
  }

  private Map<String, Certificate> loadAnchorsBySki() {
    try {
      return getAllTrustedAnchors().stream()
          .map(CertificateUtil::convertCertificate)
          .filter(Objects::nonNull)
          .filter(anchor -> anchor.getSubjectKeyIdentifier() != null)
          // Work out each curve now: these objects are shared between requests once published.
          .peek(Certificate::getKeyCurve)
          .collect(Collectors.toUnmodifiableMap(Certificate::getSubjectKeyIdentifier, Function.identity(),
              (first, second) -> first));
    } catch (Exception e) {
      log.error("Failed to load trust anchors", e);
      return Map.of();
    }
  }

  public List<X509Certificate> getAllTrustedAnchors() throws NoSuchAlgorithmException, KeyStoreException {
    TrustManagerFactory trustManagerFactory =
      TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    trustManagerFactory.init((KeyStore) null);

    X509TrustManager defaultTrustManager = (X509TrustManager)Arrays.asList(trustManagerFactory.getTrustManagers())
      .stream()
      .filter(manager -> manager instanceof X509TrustManager)
      .findFirst()
      .get();
      
    return Arrays.asList(defaultTrustManager.getAcceptedIssuers());
  }

}
