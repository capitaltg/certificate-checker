package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;

import java.time.Instant;
import java.time.ZoneId;

/**
 * A certificate's dates as instants. The entity holds them in the server's time zone, where a duration
 * across a daylight saving change would be an hour off.
 */
final class CertificateTimes {

  private CertificateTimes() {
  }

  static Instant notBefore(Certificate certificate) {
    return certificate.getNotBefore().atZone(ZoneId.systemDefault()).toInstant();
  }

  static Instant notAfter(Certificate certificate) {
    return certificate.getNotAfter().atZone(ZoneId.systemDefault()).toInstant();
  }
}
