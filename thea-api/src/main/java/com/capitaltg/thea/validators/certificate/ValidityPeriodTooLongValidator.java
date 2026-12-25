package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.CertificateValidator;

import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

/**
 * Flags a server certificate valid for longer than the CA/Browser Forum allows for a certificate issued
 * when it was. Certificates issued before the first limit here are not checked; they have all expired.
 * The limits bind only publicly trusted CAs, so chains that don't reach a trusted root are not checked.
 */
public class ValidityPeriodTooLongValidator implements CertificateValidator {

  record Limit(LocalDate from, int days) {}

  /** Newest first. */
  static final List<Limit> LIMITS = List.of(
      new Limit(LocalDate.of(2029, 3, 15), 47),
      new Limit(LocalDate.of(2027, 3, 15), 100),
      new Limit(LocalDate.of(2026, 3, 15), 200),
      new Limit(LocalDate.of(2020, 9, 1), 398));

  private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("MMMM d, yyyy", Locale.US);

  @Override
  public boolean onlyForTrustedChains() {
    return true;
  }

  @Override
  public boolean isInvalid(Certificate certificate) {
    // Self-signed covers old v1 roots, which have no basic constraints to say they are CAs.
    if (certificate.isCertificateAuthority() || certificate.getSubjectDn().equals(certificate.getIssuerDn())) {
      return false;
    }
    Limit limit = limitFor(certificate);
    return limit != null && validity(certificate).compareTo(Duration.ofDays(limit.days())) > 0;
  }

  @Override
  public String getMessage(Certificate certificate) {
    Limit limit = limitFor(certificate);
    // Rounded up, so a certificate just over the limit doesn't read as exactly at it.
    long days = validity(certificate).plusDays(1).minusNanos(1).toDays();
    return "Certificate is valid for " + days + " days, longer than the "
        + limit.days() + "-day limit for certificates issued on or after " + limit.from().format(DATE);
  }

  private static Limit limitFor(Certificate certificate) {
    // The CA/Browser Forum's dates are UTC.
    LocalDate issued = LocalDate.ofInstant(CertificateTimes.notBefore(certificate), ZoneOffset.UTC);
    return LIMITS.stream().filter(l -> !issued.isBefore(l.from())).findFirst().orElse(null);
  }

  /** The CA/Browser Forum counts both the first and last second, so add one. */
  private static Duration validity(Certificate certificate) {
    return Duration.between(CertificateTimes.notBefore(certificate), CertificateTimes.notAfter(certificate))
        .plusSeconds(1);
  }
}
