package com.capitaltg.thea.validators.certificate;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.validators.CertificateValidator;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;

/** Flags RSA keys under 2048 bits and EC keys under 256 bits. */
public class WeakKeyValidator implements CertificateValidator {

  static final int MIN_RSA_BITS = 2048;
  static final int MIN_EC_BITS = 256;

  @Override
  public boolean isInvalid(Certificate certificate) {
    if ("RSAPublicKey".equals(certificate.getKeyType())) {
      Integer bits = certificate.getKeyLength();
      return bits != null && bits < MIN_RSA_BITS;
    }
    Integer bits = ecBits(certificate);
    return bits != null && bits < MIN_EC_BITS;
  }

  @Override
  public String getMessage(Certificate certificate) {
    if ("RSAPublicKey".equals(certificate.getKeyType())) {
      return "Certificate uses weak " + certificate.getKeyLength() + "-bit RSA key";
    }
    return "Certificate uses weak " + ecBits(certificate) + "-bit EC key";
  }

  /**
   * Java no longer supports small curves such as P-224, so their keys are not read as EC keys and have no
   * key type. Work their size out from the curve named in the certificate instead.
   */
  private static Integer ecBits(Certificate certificate) {
    if ("ECPublicKey".equals(certificate.getKeyType())) {
      return certificate.getKeyLength();
    }
    String curve = certificate.getKeyCurve();
    if (curve == null || !curve.matches("[0-9]+(\\.[0-9]+)+")) {
      return null;
    }
    var parameters = ECNamedCurveTable.getByOID(new ASN1ObjectIdentifier(curve));
    return parameters == null ? null : parameters.getN().bitLength();
  }
}
