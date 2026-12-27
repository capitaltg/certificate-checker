package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.CertificateValidator;

import java.time.LocalDateTime;

public class CertificateNotYetValidValidator implements CertificateValidator {

  @Override
  public boolean isInvalid(Certificate certificate) {
    return certificate.getNotBefore().isAfter(LocalDateTime.now());
  }

  @Override
  public String getMessage(Certificate certificate) {
    return "Certificate is not yet valid";
  }
}
