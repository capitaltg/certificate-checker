package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.CertificateValidator;

import java.util.regex.Pattern;

/** Flags signatures that use a broken hash: SHA-1, MD5 or MD2, with any key type. */
public class WeakSignatureAlgorithmValidator implements CertificateValidator {

  private static final Pattern WEAK = Pattern.compile("^(SHA1|MD5|MD2)with", Pattern.CASE_INSENSITIVE);

  @Override
  public boolean isInvalid(Certificate certificate) {
    String algorithm = certificate.getSignatureAlgorithm();
    return algorithm != null && WEAK.matcher(algorithm).find();
  }

  @Override
  public String getMessage(Certificate certificate) {
    return "Certificate is signed with weak algorithm " + certificate.getSignatureAlgorithm();
  }
}
