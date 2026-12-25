package com.capitaltg.thea.validators.certificate;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class WeakCryptoValidatorsTest {

  private final WeakSignatureAlgorithmValidator signatures = new WeakSignatureAlgorithmValidator();
  private final WeakKeyValidator keys = new WeakKeyValidator();

  @Test
  void flagsSha1WithAnyKeyType() throws Exception {
    var ecdsa = certificate(ec("secp256r1"), "SHA1withECDSA");
    assertThat(signatures.isInvalid(ecdsa)).isTrue();
    assertThat(signatures.getMessage(ecdsa)).isEqualTo("Certificate is signed with weak algorithm SHA1withECDSA");

    assertThat(signatures.isInvalid(certificate(rsa(2048), "SHA1withRSA"))).isTrue();
  }

  @Test
  void flagsMd5() throws Exception {
    var md5 = certificate(rsa(2048), "MD5withRSA");
    assertThat(signatures.isInvalid(md5)).isTrue();
    assertThat(signatures.getMessage(md5)).isEqualTo("Certificate is signed with weak algorithm MD5withRSA");
  }

  @Test
  void acceptsSha256AndStronger() throws Exception {
    assertThat(signatures.isInvalid(certificate(rsa(2048), "SHA256withRSA"))).isFalse();
    assertThat(signatures.isInvalid(certificate(ec("secp384r1"), "SHA384withECDSA"))).isFalse();
  }

  @Test
  void flagsRsaKeysUnder2048Bits() throws Exception {
    var weak = certificate(rsa(1024), "SHA256withRSA");
    assertThat(keys.isInvalid(weak)).isTrue();
    assertThat(keys.getMessage(weak)).isEqualTo("Certificate uses weak 1024-bit RSA key");
    assertThat(keys.isInvalid(certificate(rsa(2048), "SHA256withRSA"))).isFalse();
  }

  @Test
  void flagsEcKeysUnder256Bits() throws Exception {
    var weak = new Certificate();
    weak.setKeyType("ECPublicKey");
    weak.setKeyLength(224);
    assertThat(keys.isInvalid(weak)).isTrue();
    assertThat(keys.getMessage(weak)).isEqualTo("Certificate uses weak 224-bit EC key");
    assertThat(keys.isInvalid(certificate(ec("secp256r1"), "SHA256withECDSA"))).isFalse();
  }

  // Java 21 can't read P-224 keys as EC keys, so the size comes from the curve named in the certificate.
  @Test
  void flagsAP224KeyJavaCannotRead() throws Exception {
    var bc = new BouncyCastleProvider();
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", bc);
    generator.initialize(new ECGenParameterSpec("secp224r1"));
    KeyPair p224 = generator.generateKeyPair();
    Date now = new Date();
    var builder = new JcaX509v3CertificateBuilder(new X500Name("CN=Issuing CA"), BigInteger.ONE, now,
        new Date(now.getTime() + 86_400_000L), new X500Name("CN=leaf.example"), p224.getPublic());
    var x509 = new JcaX509CertificateConverter().getCertificate(
        builder.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(bc).build(p224.getPrivate())));
    var certificate = new Certificate(x509);

    assertThat(keys.isInvalid(certificate)).isTrue();
    assertThat(keys.getMessage(certificate)).isEqualTo("Certificate uses weak 224-bit EC key");
  }

  @Test
  void ignoresUnknownKeyTypes() {
    var other = new Certificate();
    other.setKeyLength(512);
    assertThat(keys.isInvalid(other)).isFalse();
  }

  private static KeyPair rsa(int bits) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(bits);
    return generator.generateKeyPair();
  }

  private static KeyPair ec(String curve) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec(curve));
    return generator.generateKeyPair();
  }

  private static Certificate certificate(KeyPair keys, String signatureAlgorithm) throws Exception {
    Date now = new Date();
    var builder = new JcaX509v3CertificateBuilder(new X500Name("CN=Issuing CA"), BigInteger.ONE, now,
        new Date(now.getTime() + 86_400_000L), new X500Name("CN=leaf.example"), keys.getPublic());
    var x509 = new JcaX509CertificateConverter()
        .getCertificate(builder.build(new JcaContentSignerBuilder(signatureAlgorithm).build(keys.getPrivate())));
    return new Certificate(x509);
  }
}
