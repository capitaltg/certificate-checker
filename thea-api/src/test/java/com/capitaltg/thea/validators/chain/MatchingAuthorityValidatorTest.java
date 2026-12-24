package com.capitaltg.thea.validators.chain;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;

import java.util.List;

import org.junit.jupiter.api.Test;

class MatchingAuthorityValidatorTest {

  private final MatchingAuthorityValidator validator = new MatchingAuthorityValidator();

  private final Certificate leaf = certificate("CN=leaf", "CN=Issuing CA", "L", "I");
  private final Certificate intermediate = certificate("CN=Issuing CA", "CN=Root", "I", "R");
  private final Certificate root = certificate("CN=Root", "CN=Root", "R", "R");

  @Test
  void acceptsAChainInOrder() {
    assertThat(validator.isInvalid(List.of(leaf, intermediate, root))).isFalse();
  }

  @Test
  void acceptsTheServerCertificateAlone() {
    assertThat(validator.isInvalid(List.of(leaf))).isFalse();
  }

  @Test
  void flagsCertificatesOutOfOrder() {
    assertThat(validator.isInvalid(List.of(leaf, root, intermediate))).isTrue();
  }

  @Test
  void flagsAnUnrelatedIntermediate() {
    var other = certificate("CN=Other CA", "CN=Root", "O", "R");
    assertThat(validator.isInvalid(List.of(leaf, other))).isTrue();
  }

  @Test
  void flagsADuplicatedCertificate() {
    assertThat(validator.isInvalid(List.of(leaf, intermediate, intermediate))).isTrue();
  }

  // Used to throw a NullPointerException, which failed the whole check.
  @Test
  void matchesByNameWhenTheIssuerHasNoSubjectKeyIdentifier() {
    var oldRoot = certificate("CN=Root", "CN=Root", null, null);
    assertThat(validator.isInvalid(List.of(leaf, intermediate, oldRoot))).isFalse();
  }

  @Test
  void matchesByNameWhenTheCertificateHasNoAuthorityKeyIdentifier() {
    var leafWithoutAki = certificate("CN=leaf", "CN=Issuing CA", "L", null);
    assertThat(validator.isInvalid(List.of(leafWithoutAki, intermediate))).isFalse();
  }

  @Test
  void flagsANameMismatchWhenIdentifiersAreMissing() {
    var otherRoot = certificate("CN=Other Root", "CN=Other Root", null, null);
    assertThat(validator.isInvalid(List.of(leaf, intermediate, otherRoot))).isTrue();
  }

  @Test
  void prefersKeyIdentifiersOverMatchingNames() {
    var sameNameOtherKey = certificate("CN=Issuing CA", "CN=Root", "X", "R");
    assertThat(validator.isInvalid(List.of(leaf, sameNameOtherKey))).isTrue();
  }

  private static Certificate certificate(String subjectDn, String issuerDn, String ski, String aki) {
    var certificate = new Certificate();
    certificate.setSubjectDn(subjectDn);
    certificate.setIssuerDn(issuerDn);
    certificate.setSubjectKeyIdentifier(ski);
    certificate.setAuthorityKeyIdentifier(aki);
    return certificate;
  }
}
