package com.capitaltg.thea.validators;

import com.capitaltg.thea.entities.Certificate;

public interface CertificateValidator {

  boolean isInvalid(Certificate certificate);

  /** The warning for a certificate this validator found invalid; it may name what was found. */
  String getMessage(Certificate certificate);

  /** True for checks of rules that bind only publicly trusted CAs, so are skipped for private ones. */
  default boolean onlyForTrustedChains() {
    return false;
  }

}
