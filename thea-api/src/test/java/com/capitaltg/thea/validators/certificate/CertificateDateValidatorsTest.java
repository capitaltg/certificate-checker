package com.capitaltg.thea.validators.certificate;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * Dates are worked out as instants and stored the way the entity stores them (local time), so these
 * pass in any time zone and across daylight saving changes.
 */
class CertificateDateValidatorsTest {

  private static final Instant NOW = Instant.now();

  @Nested
  class NotYetValid {

    private final CertificateNotYetValidValidator validator = new CertificateNotYetValidValidator();

    @Test
    void flagsACertificateThatStartsInTheFuture() {
      assertThat(validator.isInvalid(leaf(NOW.plus(days(1)), NOW.plus(days(91))))).isTrue();
    }

    @Test
    void acceptsACertificateAlreadyInEffect() {
      assertThat(validator.isInvalid(leaf(NOW.minus(days(1)), NOW.plus(days(89))))).isFalse();
    }
  }

  @Nested
  class ExpiringSoon {

    private final CertificateExpiringSoonValidator validator = new CertificateExpiringSoonValidator();

    @Test
    void warnsAYearLongCertificateWithinThirtyDays() {
      assertThat(validator.isInvalid(leaf(NOW.minus(days(340)), NOW.plus(days(25))))).isTrue();
      assertThat(validator.isInvalid(leaf(NOW.minus(days(330)), NOW.plus(days(35))))).isFalse();
    }

    // A quarter of 90 days is 22.5 days; Let's Encrypt renews at 30 days left, so 25 days left is
    // normal and 20 means renewal has failed.
    @Test
    void warnsANinetyDayCertificateWithinAQuarterOfItsLifetime() {
      assertThat(validator.isInvalid(leaf(NOW.minus(days(65)), NOW.plus(days(25))))).isFalse();
      assertThat(validator.isInvalid(leaf(NOW.minus(days(70)), NOW.plus(days(20))))).isTrue();
    }

    @Test
    void leavesExpiredCertificatesToTheExpiredCheck() {
      assertThat(validator.isInvalid(leaf(NOW.minus(days(91)), NOW.minus(days(1))))).isFalse();
    }

    @Test
    void ignoresCaCertificates() {
      var ca = leaf(NOW.minus(days(3000)), NOW.plus(days(5)));
      ca.setCertificateAuthority(true);
      assertThat(validator.isInvalid(ca)).isFalse();
    }

    @Test
    void saysHowManyDaysAreLeft() {
      Duration hour = Duration.ofHours(1);
      assertThat(validator.getMessage(leaf(NOW.minus(days(70)), NOW.plus(days(20)).plus(hour))))
          .isEqualTo("Certificate expires in 20 days");
      assertThat(validator.getMessage(leaf(NOW.minus(days(70)), NOW.plus(days(1)).plus(hour))))
          .isEqualTo("Certificate expires in 1 day");
      assertThat(validator.getMessage(leaf(NOW.minus(days(70)), NOW.plus(Duration.ofHours(3)))))
          .isEqualTo("Certificate expires in less than a day");
    }
  }

  @Nested
  class ValidityPeriodTooLong {

    private final ValidityPeriodTooLongValidator validator = new ValidityPeriodTooLongValidator();

    @Test
    void allowsExactlyTheLimitCountingBothEnds() {
      var start = utc(2026, 4, 1);
      assertThat(validator.isInvalid(leaf(start, start.plus(days(200)).minusSeconds(1)))).isFalse();
      assertThat(validator.isInvalid(leaf(start, start.plus(days(200))))).isTrue();
    }

    @Test
    void usesTheLimitInForceWhenTheCertificateWasIssued() {
      var before = utc(2026, 3, 15).minusSeconds(1);
      assertThat(validator.isInvalid(leaf(before, before.plus(days(397))))).isFalse();
      assertThat(validator.isInvalid(leaf(before, before.plus(days(399))))).isTrue();

      var after = utc(2026, 3, 15);
      assertThat(validator.isInvalid(leaf(after, after.plus(days(397))))).isTrue();

      var in2027 = utc(2027, 3, 15);
      assertThat(validator.isInvalid(leaf(in2027, in2027.plus(days(150))))).isTrue();
      assertThat(validator.isInvalid(leaf(in2027, in2027.plus(days(90))))).isFalse();

      var in2029 = utc(2029, 3, 15);
      assertThat(validator.isInvalid(leaf(in2029, in2029.plus(days(90))))).isTrue();
    }

    @Test
    void skipsCertificatesIssuedBeforeAnyLimit() {
      var old = utc(2019, 1, 1);
      assertThat(validator.isInvalid(leaf(old, old.plus(days(800))))).isFalse();
    }

    @Test
    void ignoresCaAndSelfSignedCertificates() {
      var start = utc(2026, 4, 1);
      var ca = leaf(start, start.plus(days(3650)));
      ca.setCertificateAuthority(true);
      assertThat(validator.isInvalid(ca)).isFalse();

      var v1Root = leaf(start, start.plus(days(3650)));
      v1Root.setIssuerDn(v1Root.getSubjectDn());
      assertThat(validator.isInvalid(v1Root)).isFalse();
    }

    @Test
    void namesTheLengthAndTheLimit() {
      var start = utc(2026, 4, 1);
      assertThat(validator.getMessage(leaf(start, start.plus(days(365)).minusSeconds(1))))
          .isEqualTo("Certificate is valid for 365 days, longer than the 200-day limit for certificates "
              + "issued on or after March 15, 2026");
      assertThat(validator.getMessage(leaf(start, start.plus(days(200)))))
          .startsWith("Certificate is valid for 201 days, longer than the 200-day limit");
    }
  }

  private static Duration days(long days) {
    return Duration.ofDays(days);
  }

  private static Instant utc(int year, int month, int day) {
    return LocalDate.of(year, month, day).atStartOfDay(ZoneOffset.UTC).toInstant();
  }

  private static Certificate leaf(Instant notBefore, Instant notAfter) {
    var certificate = new Certificate();
    certificate.setSubjectDn("CN=leaf.example");
    certificate.setIssuerDn("CN=Issuing CA");
    certificate.setNotBefore(LocalDateTime.ofInstant(notBefore, ZoneId.systemDefault()));
    certificate.setNotAfter(LocalDateTime.ofInstant(notAfter, ZoneId.systemDefault()));
    return certificate;
  }
}
