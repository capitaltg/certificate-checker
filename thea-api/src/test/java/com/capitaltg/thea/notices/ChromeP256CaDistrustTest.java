package com.capitaltg.thea.notices;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.entities.CertificateChain;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class ChromeP256CaDistrustTest {

  // a root (trust anchor), an intermediate and a server certificate, with each key type we need
  private static final Issued ROOT_P384 = Issued.root("Root P-384", ec("secp384r1"));
  private static final Issued ROOT_P256 = Issued.root("Root P-256", ec("secp256r1"));
  private static final Issued ROOT_RSA = Issued.root("Root RSA", rsa());

  @Test
  void flagsAP256Intermediate() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp256r1"), true);
    Issued leaf = ca.issue("leaf.example", ec("secp256r1"), false);
    ChainNotice notice = check(leaf, ca).orElseThrow();
    assertThat(notice.code()).isEqualTo(ChromeP256CaDistrust.CODE);
    assertThat(notice.message())
        .isEqualTo("Chrome plans to stop trusting this chain on March 15, 2027 because Example ECC CA uses an"
            + " ECDSA P-256 key. Replace the certificate with one from a CA that does not use a P-256 key.");
    assertThat(notice.link()).startsWith("https://");
  }

  @Test
  void flagsAP256RootTheServerDidNotSend() {
    Issued ca = ROOT_P256.issue("Example ECC CA", ec("secp384r1"), true);
    Issued leaf = ca.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(leaf, ca).orElseThrow().message()).contains("because Root P-256 uses");
  }

  @Test
  void namesEveryAffectedCa() {
    Issued upper = ROOT_P256.issue("Upper CA", ec("secp256r1"), true);
    Issued lower = upper.issue("Lower CA", ec("secp256r1"), true);
    Issued leaf = lower.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(leaf, lower, upper).orElseThrow().message())
        .contains("because Lower CA, Upper CA and Root P-256 use an ECDSA P-256 key");
  }

  @Test
  void ignoresTheServersOwnP256Key() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp384r1"), true);
    assertThat(check(ca.issue("leaf.example", ec("secp256r1"), false), ca)).isEmpty();
    // even when it is marked as a CA, e.g. a self-signed appliance certificate
    Issued selfSigned = Issued.root("appliance.local", ec("secp256r1"));
    assertThat(check(selfSigned)).isEmpty();
  }

  @Test
  void ignoresCasThatAreNotOnThePath() {
    Issued leftover = ROOT_P384.issue("Old ECC CA", ec("secp256r1"), true);
    Issued ca = ROOT_P384.issue("Example RSA CA", rsa(), true);
    assertThat(check(ca.issue("leaf.example", ec("secp256r1"), false), leftover, ca)).isEmpty();
  }

  @Test
  void ignoresChainsThatDoNotReachATrustAnchor() {
    Issued privateRoot = Issued.root("Private Root", ec("secp256r1"));
    Issued ca = privateRoot.issue("Private CA", ec("secp256r1"), true);
    Issued leaf = ca.issue("leaf.internal", ec("secp256r1"), false);
    assertThat(check(leaf, ca, privateRoot)).isEmpty();
    // incomplete chain: the intermediate is missing
    Issued publicCa = ROOT_P384.issue("Example ECC CA", ec("secp256r1"), true);
    assertThat(check(publicCa.issue("leaf.example", ec("secp256r1"), false))).isEmpty();
  }

  @Test
  void findsTheServerCertificateWhenAStoredChainComesBackOutOfOrder() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp256r1"), true);
    Issued leaf = ca.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(ca, leaf).orElseThrow().message()).contains("because Example ECC CA uses");
  }

  @Test
  void triesEachCrossSignedCopyOfACa() {
    KeyPair caKeys = ec("secp256r1");
    Issued viaPrivateRoot = Issued.root("Private Root", ec("secp384r1")).issue("Example ECC CA", caKeys, true);
    Issued viaPublicRoot = ROOT_P384.issue("Example ECC CA", caKeys, true);
    Issued leaf = viaPublicRoot.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(leaf, viaPrivateRoot, viaPublicRoot).orElseThrow().message())
        .contains("because Example ECC CA uses");
  }

  @Test
  void flagsAP256CaOnAnyPathToATrustedRoot() {
    // the server's CA is signed directly by the root and also cross-signed by a P-256 CA
    KeyPair caKeys = ec("secp384r1");
    Issued direct = ROOT_P384.issue("Example ECC CA", caKeys, true);
    Issued bridge = ROOT_P384.issue("Bridge CA", ec("secp256r1"), true);
    Issued viaBridge = bridge.issue("Example ECC CA", caKeys, true);
    Issued leaf = direct.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(leaf, direct, viaBridge, bridge).orElseThrow().message()).contains("because Bridge CA uses");
    assertThat(check(leaf, viaBridge, bridge, direct).orElseThrow().message()).contains("because Bridge CA uses");
  }

  @Test
  void countsEveryCertificateAboveTheServersAsACa() {
    // an issuer without basic constraints is still acting as a CA
    Issued ca = ROOT_P384.issue("Odd CA", ec("secp256r1"), false);
    Issued leaf = ca.issue("leaf.example", ec("secp384r1"), false);
    assertThat(check(leaf, ca).orElseThrow().message()).contains("because Odd CA uses");
  }

  @Test
  void findsAServerCertificateMarkedAsACa() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp256r1"), true);
    Issued leaf = ca.issue("appliance.example", ec("secp384r1"), true);
    assertThat(check(ca, leaf).orElseThrow().message()).contains("because Example ECC CA uses");
    List<Certificate> served = new java.util.ArrayList<>();
    served.add(null);
    served.add(ca.certificate);
    served.add(leaf.certificate);
    assertThat(ChromeP256CaDistrust.check(served, ChromeP256CaDistrustTest::anchor)).isPresent();
  }

  @Test
  void ignoresMissingCertificates() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp256r1"), true);
    Issued leaf = ca.issue("leaf.example", ec("secp384r1"), false);
    List<Certificate> served = new java.util.ArrayList<>();
    served.add(null);
    served.add(leaf.certificate);
    served.add(ca.certificate);
    assertThat(ChromeP256CaDistrust.check(served, ski -> ski.equals(ROOT_P384.certificate.getSubjectKeyIdentifier())
        ? Optional.of(ROOT_P384.certificate) : Optional.empty())).isPresent();
    List<Certificate> nothing = new java.util.ArrayList<>();
    nothing.add(null);
    assertThat(ChromeP256CaDistrust.check(nothing, ski -> Optional.empty())).isEmpty();
  }

  @Test
  void ignoresRsaChains() {
    Issued ca = ROOT_RSA.issue("Example RSA CA", rsa(), true);
    assertThat(check(ca.issue("leaf.example", rsa(), false), ca)).isEmpty();
    assertThat(ChromeP256CaDistrust.check(null, ski -> Optional.empty())).isEmpty();
    assertThat(ChromeP256CaDistrust.check(List.of(), ski -> Optional.empty())).isEmpty();
  }

  @Test
  void namesTheCurveAndSizeOfKeys() {
    assertThat(ROOT_P256.certificate.getKeyCurve()).isEqualTo("P-256");
    assertThat(ROOT_P256.certificate.getKeyLength()).isEqualTo(256);
    assertThat(ROOT_P384.certificate.getKeyCurve()).isEqualTo("P-384");
    assertThat(ROOT_P384.certificate.getKeyLength()).isEqualTo(384);
    assertThat(Issued.root("c", ec("secp521r1")).certificate.getKeyLength()).isEqualTo(521);
    assertThat(ROOT_RSA.certificate.getKeyCurve()).isNull();
    assertThat(ROOT_RSA.certificate.getKeyLength()).isEqualTo(2048);
    assertThat(new Certificate().getKeyCurve()).isNull();
  }

  @Test
  void correctsTheKeySizeOfEcCertificatesSavedBeforeTheFix() {
    Certificate saved = ROOT_P256.issue("leaf.example", ec("secp256r1"), false).certificate;
    saved.setKeyLength(360);
    assertThat(saved.getKeyLength()).isEqualTo(256);
  }

  @Test
  void chainsHaveNoNoticesWithoutCertificates() {
    assertThat(new CertificateChain().getNotices()).isEmpty();
    assertThat(new CertificateChain().isCaKeysChecked()).isFalse();
  }

  @Test
  void checksCaKeysOnlyWhenTheChainReachesATrustedRoot() {
    Issued ca = ROOT_RSA.issue("Example RSA CA", rsa(), true);
    Issued leaf = ca.issue("leaf.example", rsa(), false);
    assertThat(canCheck(leaf, ca)).isTrue();
    // a chain that sends its root still gets checked
    assertThat(canCheck(leaf, ca, ROOT_RSA)).isTrue();
    assertThat(canCheck(leaf)).isFalse();
    Issued privateRoot = Issued.root("Private Root", rsa());
    assertThat(canCheck(privateRoot.issue("leaf.internal", rsa(), false), privateRoot)).isFalse();
    assertThat(ChromeP256CaDistrust.canCheck(null, ski -> Optional.empty())).isFalse();
  }

  @Test
  void cannotCheckAnEcCaWhoseKeyCannotBeRead() {
    Issued ca = ROOT_P384.issue("Example ECC CA", ec("secp384r1"), true);
    Issued leaf = ca.issue("leaf.example", ec("secp384r1"), false);
    ca.certificate.setBase64Encoding("not a certificate"); // before anything reads its curve
    assertThat(canCheck(leaf, ca)).isFalse();
  }

  private static Optional<ChainNotice> check(Issued... served) {
    return ChromeP256CaDistrust.check(certificates(served), ChromeP256CaDistrustTest::anchor);
  }

  private static boolean canCheck(Issued... served) {
    return ChromeP256CaDistrust.canCheck(certificates(served), ChromeP256CaDistrustTest::anchor);
  }

  private static List<Certificate> certificates(Issued... served) {
    return Stream.of(served).map(issued -> issued.certificate).toList();
  }

  private static Optional<Certificate> anchor(String ski) {
    return Stream.of(ROOT_P384, ROOT_P256, ROOT_RSA)
        .map(root -> root.certificate)
        .filter(root -> ski.equals(root.getSubjectKeyIdentifier()))
        .findFirst();
  }

  private static KeyPair ec(String curve) {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec(curve));
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static KeyPair rsa() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
      generator.initialize(2048);
      return generator.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /** A generated certificate and its key pair, able to issue certificates below it. */
  private record Issued(X500Name name, KeyPair keys, Certificate certificate) {

    static Issued root(String cn, KeyPair keys) {
      X500Name name = new X500Name("CN=" + cn);
      return new Issued(name, keys, build(name, keys, name, keys, true));
    }

    Issued issue(String cn, KeyPair subjectKeys, boolean ca) {
      X500Name subject = new X500Name("CN=" + cn);
      return new Issued(subject, subjectKeys, build(subject, subjectKeys, name, keys, ca));
    }

    private static Certificate build(X500Name subject, KeyPair subjectKeys, X500Name issuer, KeyPair issuerKeys,
        boolean ca) {
      try {
        Date now = new Date();
        var utils = new JcaX509ExtensionUtils();
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(System.nanoTime()), now,
            new Date(now.getTime() + 86_400_000L), subject, subjectKeys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.subjectKeyIdentifier, false,
            utils.createSubjectKeyIdentifier(subjectKeys.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
            utils.createAuthorityKeyIdentifier(issuerKeys.getPublic()));
        String algorithm = issuerKeys.getPrivate().getAlgorithm().equals("RSA") ? "SHA256withRSA" : "SHA256withECDSA";
        return new Certificate(new JcaX509CertificateConverter()
            .getCertificate(builder.build(new JcaContentSignerBuilder(algorithm).build(issuerKeys.getPrivate()))));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }
  }
}
