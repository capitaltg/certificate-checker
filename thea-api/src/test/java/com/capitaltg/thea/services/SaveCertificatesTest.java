package com.capitaltg.thea.services;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.entities.CertificateChain;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.hibernate.SessionFactory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

/** Saves chains through the service against the in-memory test database. */
@SpringBootTest
class SaveCertificatesTest {

  @Autowired
  CertificateService service;

  @Autowired
  SessionFactory sessionFactory;

  @Test
  void fillsInCertificateDataMissingFromAnOldRow() throws Exception {
    X509Certificate ecRoot = selfSignedP256("Old Row CA");
    String sha256 = new Certificate(ecRoot).getSha256();
    service.saveThem(chainOf(new Certificate(ecRoot)));
    // make it look like an old row: no certificate, and the key size the old code worked out
    try (var session = sessionFactory.openSession()) {
      session.beginTransaction();
      session.createMutationQuery(
          "update Certificate set base64Encoding = null, keyType = null, keyLength = 360 where sha256 = :sha256")
          .setParameter("sha256", sha256)
          .executeUpdate();
      session.getTransaction().commit();
    }
    assertThat(load(sha256).getBase64Encoding()).isNull();

    service.saveThem(chainOf(new Certificate(ecRoot)));

    Certificate reloaded = load(sha256);
    assertThat(reloaded.getBase64Encoding()).isNotBlank();
    assertThat(reloaded.getKeyCurve()).isEqualTo("P-256");
    assertThat(reloaded.getKeyType()).isEqualTo("ECPublicKey");
    assertThat(reloaded.getKeyLength()).isEqualTo(256);
    // the stored key length too, not just the one worked out from the curve on read
    try (var session = sessionFactory.openSession()) {
      assertThat(session.createSelectionQuery("select keyLength from Certificate where sha256 = :sha256", Integer.class)
          .setParameter("sha256", sha256)
          .getSingleResult()).isEqualTo(256);
    }
  }

  @Test
  void leavesCompleteRowsAlone() throws Exception {
    X509Certificate ecRoot = selfSignedP256("Complete Row CA");
    service.saveThem(chainOf(new Certificate(ecRoot)));
    Certificate fresh = new Certificate(ecRoot);
    fresh.setBase64Encoding("not used");
    service.saveThem(chainOf(fresh));
    assertThat(load(fresh.getSha256()).getBase64Encoding()).isNotEqualTo("not used");
  }

  // Warnings such as "expires in 10 days" depend on the date, so a re-scan must not show the first scan's.
  @Test
  void keepsTheWarningsOfTheLatestScan() throws Exception {
    X509Certificate ecRoot = selfSignedP256("Rescanned CA");
    Certificate first = new Certificate(ecRoot);
    first.setWarnings(new ArrayList<>(List.of("Certificate expires in 20 days")));
    service.saveThem(chainOf(first));

    Certificate second = new Certificate(ecRoot);
    second.setWarnings(new ArrayList<>(List.of("Certificate expires in 10 days")));
    CertificateChain chain = chainOf(second);
    service.saveThem(chain);

    assertThat(chain.getCertificates().get(0).getWarnings()).containsExactly("Certificate expires in 10 days");
    assertThat(load(second.getSha256()).getWarnings()).containsExactly("Certificate expires in 10 days");
  }

  private static CertificateChain chainOf(Certificate certificate) {
    CertificateChain chain = new CertificateChain();
    chain.setHostname("save.example");
    chain.setCertificates(new ArrayList<>(List.of(certificate)));
    return chain;
  }

  private Certificate load(String sha256) {
    try (var session = sessionFactory.openSession()) {
      return session.bySimpleNaturalId(Certificate.class).load(sha256);
    }
  }

  /** A fresh certificate for each test, so they don't share rows. */
  private static X509Certificate selfSignedP256(String cn) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair keys = generator.generateKeyPair();
    X500Name name = new X500Name("CN=" + cn);
    Date now = new Date();
    var builder = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(System.nanoTime()), now,
        new Date(now.getTime() + 86_400_000L), name, keys.getPublic());
    builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
    return new JcaX509CertificateConverter()
        .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
  }
}
