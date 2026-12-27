package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.CertificateValidator;

import java.time.Duration;
import java.time.Instant;

/**
 * Flags a server certificate with less than 30 days or a quarter of its lifetime left, whichever is
 * shorter. Automated renewal normally happens before that, so this fires when renewal has failed or a
 * manual one is due. CA certificates are covered by the chain's intermediate expiry check.
 */
public class CertificateExpiringSoonValidator implements CertificateValidator {

  static final Duration MAX_WARNING = Duration.ofDays(30);

  @Override
  public boolean isInvalid(Certificate certificate) {
    if (certificate.isCertificateAuthority()) {
      return false;
    }
    Duration remaining = Duration.between(Instant.now(), CertificateTimes.notAfter(certificate));
    if (remaining.isNegative() || remaining.isZero()) {
      return false; // reported as expired
    }
    Duration lifetime = Duration.between(CertificateTimes.notBefore(certificate), CertificateTimes.notAfter(certificate));
    Duration warning = lifetime.dividedBy(4);
    if (warning.compareTo(MAX_WARNING) > 0) {
      warning = MAX_WARNING;
    }
    return remaining.compareTo(warning) < 0;
  }

  @Override
  public String getMessage(Certificate certificate) {
    long days = Duration.between(Instant.now(), CertificateTimes.notAfter(certificate)).toDays();
    if (days < 1) {
      return "Certificate expires in less than a day";
    }
    return "Certificate expires in " + days + (days == 1 ? " day" : " days");
  }
}
