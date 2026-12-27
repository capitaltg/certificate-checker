package com.capitaltg.thea.certificates;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.entities.CertificateChain;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

class CertificateChainValidatorTest {

  private static final String TOO_LONG = "Certificate is valid for 365 days";

  private final CertificateChainValidator validator = new CertificateChainValidator();

  @Test
  void flagsAnOverLongCertificateFromATrustedCa() {
    var leaf = yearLongLeaf(TrustAnchorManager.singleton().subjectKeyIdentifiers.get(0));
    validator.validateCertificateChain(chainOf(leaf));
    assertThat(leaf.getWarnings()).anyMatch(w -> w.startsWith(TOO_LONG));
  }

  // Private CAs are not bound by the CA/Browser Forum's limits.
  @Test
  void skipsTheValidityLimitForAPrivateCa() {
    var leaf = yearLongLeaf("not a trusted key");
    validator.validateCertificateChain(chainOf(leaf));
    assertThat(leaf.getWarnings()).noneMatch(w -> w.startsWith(TOO_LONG));
  }

  // An unrelated public CA certificate appended to a private chain doesn't make the server's certificate
  // publicly trusted.
  @Test
  void skipsTheValidityLimitWhenOnlyAnUnrelatedCertificateIsTrusted() {
    var leaf = yearLongLeaf("private CA key");
    var unrelated = new Certificate();
    unrelated.setSubjectDn("CN=Some Public CA");
    unrelated.setIssuerDn("CN=Some Public Root");
    unrelated.setCertificateAuthority(true);
    unrelated.setSubjectKeyIdentifier("unrelated CA key");
    unrelated.setAuthorityKeyIdentifier(TrustAnchorManager.singleton().subjectKeyIdentifiers.get(0));
    unrelated.setSha256("sha256-unrelated");
    unrelated.setSignatureAlgorithm("SHA256withRSA");
    unrelated.setNotBefore(LocalDateTime.of(2025, 1, 1, 0, 0));
    unrelated.setNotAfter(LocalDateTime.of(2035, 1, 1, 0, 0));
    var chain = chainOf(leaf);
    chain.getCertificates().add(unrelated);

    validator.validateCertificateChain(chain);

    assertThat(leaf.getWarnings()).noneMatch(w -> w.startsWith(TOO_LONG));
  }

  private static Certificate yearLongLeaf(String authorityKeyIdentifier) {
    var start = LocalDateTime.of(2026, 4, 1, 0, 0);
    var leaf = new Certificate();
    leaf.setSubjectDn("CN=leaf.example");
    leaf.setIssuerDn("CN=Issuing CA");
    leaf.setAuthorityKeyIdentifier(authorityKeyIdentifier);
    leaf.setSha256("sha256-" + authorityKeyIdentifier);
    leaf.setSignatureAlgorithm("SHA256withRSA");
    leaf.setNotBefore(start);
    leaf.setNotAfter(start.plusDays(365).minusSeconds(1));
    leaf.setSubjectAlternativeNames(List.of("leaf.example"));
    return leaf;
  }

  private static CertificateChain chainOf(Certificate certificate) {
    var chain = new CertificateChain();
    chain.setCertificates(new ArrayList<>(List.of(certificate)));
    return chain;
  }
}
