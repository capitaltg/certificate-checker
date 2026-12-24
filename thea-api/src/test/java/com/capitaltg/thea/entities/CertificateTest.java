package com.capitaltg.thea.entities;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class CertificateTest {

  // RFC 5280 lets the authority key identifier name the issuer and its serial number instead of a key
  // identifier. Reading one used to throw, which made the whole chain check fail.
  @Test
  void readsAnAuthorityKeyIdentifierWithoutAKeyIdentifier() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(256);
    KeyPair keys = generator.generateKeyPair();
    X500Name issuer = new X500Name("CN=Issuing CA");
    Date now = new Date();
    var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.ONE, now,
        new Date(now.getTime() + 86_400_000L), new X500Name("CN=leaf.example"), keys.getPublic());
    builder.addExtension(Extension.authorityKeyIdentifier, false,
        new AuthorityKeyIdentifier(new GeneralNames(new GeneralName(issuer)), BigInteger.TEN));
    var x509 = new JcaX509CertificateConverter()
        .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));

    Certificate certificate = new Certificate(x509);

    assertThat(certificate.getAuthorityKeyIdentifier()).isNull();
    assertThat(certificate.getIssuerDn()).isEqualTo("CN=Issuing CA");
  }
}
