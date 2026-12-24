package com.capitaltg.thea.validators.chain;

import java.util.List;
import java.util.Objects;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.ChainValidator;

/**
 * Validates that each certificate is followed by its issuer: the next certificate's subject key identifier
 * matches its authority key identifier. When either identifier is missing, as in some older CA certificates,
 * the issuer and subject names are compared instead.
 */
public class MatchingAuthorityValidator implements ChainValidator {

  @Override
  public boolean isInvalid(List<Certificate> certificates) {
    for (int i = 1; i < certificates.size(); i++) {
      if (!isIssuedBy(certificates.get(i - 1), certificates.get(i))) {
        return true;
      }
    }
    return false;
  }

  private static boolean isIssuedBy(Certificate certificate, Certificate issuer) {
    var authorityKeyIdentifier = certificate.getAuthorityKeyIdentifier();
    var subjectKeyIdentifier = issuer.getSubjectKeyIdentifier();
    if (authorityKeyIdentifier != null && subjectKeyIdentifier != null) {
      return authorityKeyIdentifier.equals(subjectKeyIdentifier);
    }
    return Objects.equals(certificate.getIssuerDn(), issuer.getSubjectDn());
  }

  @Override
  public String getMessage() {
    return "Invalid certificate chain; mismatched subject and authority key identifiers";
  }

}
