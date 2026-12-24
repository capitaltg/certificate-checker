package com.capitaltg.thea.entities;

import static com.capitaltg.thea.util.CertificateUtil.hexify;

import com.capitaltg.thea.util.CertificateUtil;
import com.capitaltg.thea.util.ListSerializer;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.stream.Collectors;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;

import org.apache.commons.codec.binary.StringUtils;
import org.apache.commons.codec.binary.Base64;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.hibernate.annotations.NaturalId;

@Entity
@Getter
@Setter
@Table(name = "Certificate")
public class Certificate {

  public static final String CURVE_P256 = "P-256";

  @Transient
  @Getter(AccessLevel.NONE)
  @Setter(AccessLevel.NONE)
  private transient String keyCurve;
  @Transient
  @Getter(AccessLevel.NONE)
  @Setter(AccessLevel.NONE)
  private transient boolean keyCurveResolved;

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  @Column(unique = true, nullable = false)
  long certificateId;

  @NaturalId
  @Column(columnDefinition = "TEXT", unique = true, nullable = false)
  String sha256;
  @Column(columnDefinition = "TEXT")
  String subjectDn;
  String commonName;
  String issuerDn;
  String serialNumber;
  String signatureAlgorithm;
  String subjectKeyIdentifier;
  String authorityKeyIdentifier;
  boolean trusted;
  boolean certificateAuthority;
  LocalDateTime notBefore;
  LocalDateTime notAfter;
  @Column(columnDefinition = "TEXT")
  String sha1;
  @Column(columnDefinition = "TEXT")
  String md5;
  @Column(columnDefinition = "TEXT")
  String base64Encoding;
  String keyType;
  Integer keyLength;
  @Column(columnDefinition = "TEXT")
  @Convert(converter = ListSerializer.class)
  List<String> warnings = new ArrayList<>();
  @Column(columnDefinition = "TEXT")
  @Convert(converter = ListSerializer.class)
  List<String> subjectAlternativeNames;

  public Certificate() {
  }

  public Certificate(X509Certificate certificate)
      throws IOException, CertificateParsingException, CertificateEncodingException, NoSuchAlgorithmException {
    this.signatureAlgorithm = certificate.getSigAlgName();
    this.subjectDn = certificate.getSubjectDN().getName().replaceAll("[^\\p{ASCII}]", "?");
    this.issuerDn = certificate.getIssuerDN().getName().replaceAll("[^\\p{ASCII}]", "?");
    this.serialNumber = certificate.getSerialNumber().toString(16).toUpperCase();
    this.notBefore = LocalDateTime.ofInstant(certificate.getNotBefore().toInstant(), ZoneId.systemDefault());
    this.notAfter = LocalDateTime.ofInstant(certificate.getNotAfter().toInstant(), ZoneId.systemDefault());
    this.sha1 = hexify(MessageDigest.getInstance("SHA-1").digest(certificate.getEncoded()));
    this.sha256 = hexify(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
    this.md5 = hexify(MessageDigest.getInstance("MD5").digest(certificate.getEncoded()));
    this.base64Encoding = StringUtils.newStringUsAscii(Base64.encodeBase64(certificate.getEncoded(), true)).trim();

    if (certificate.getPublicKey() instanceof RSAPublicKey) {
      RSAPublicKey rsaPk = (RSAPublicKey) certificate.getPublicKey();
      this.keyType = "RSAPublicKey";
      this.keyLength = rsaPk.getModulus().bitLength();
    } else if (certificate.getPublicKey() instanceof ECPublicKey) {
      ECPublicKey ecPublicKey = (ECPublicKey) certificate.getPublicKey();
      this.keyType = "ECPublicKey";
      this.keyLength = ecPublicKey.getParams().getOrder().bitLength();
    }

    byte[] data = certificate.getEncoded();
    X509CertificateHolder holder = new X509CertificateHolder(data);
    var extensions = holder.getExtensions();

    commonName = extractCommonName(certificate);

    subjectKeyIdentifier = CertificateUtil.getSubjectKeyIdentifier(certificate);

    if (extensions != null) {
      var value = extensions.getExtensionParsedValue(Extension.authorityKeyIdentifier);
      if (value != null) {
        AuthorityKeyIdentifier aki = AuthorityKeyIdentifier.getInstance(value.toASN1Primitive().getEncoded());
        // Null when the extension names the issuer and serial number instead of a key identifier.
        byte[] keyIdentifier = aki.getKeyIdentifier();
        authorityKeyIdentifier = keyIdentifier == null ? null : hexify(keyIdentifier);
      }

      value = extensions.getExtensionParsedValue(Extension.basicConstraints);
      if (value != null) {
        BasicConstraints bc = BasicConstraints.getInstance(value.toASN1Primitive().getEncoded());
        if (bc.isCA()) {
          this.certificateAuthority = true;
        }
      }
    }

    Collection<List<?>> alternativeNames = certificate.getSubjectAlternativeNames();
    if (alternativeNames != null) {
      this.subjectAlternativeNames = alternativeNames.stream()
          .map(list -> list.get(1).toString())
          .collect(Collectors.toList());
    } else {
      subjectAlternativeNames = new ArrayList<>();
    }
  }

  /**
   * The named curve of an EC public key (e.g. "P-256"), the curve's OID for other curves, or null
   * for non-EC keys. Worked out from the stored certificate, so it is there for old results too.
   */
  public String getKeyCurve() {
    if (!keyCurveResolved) {
      keyCurve = parseKeyCurve();
      keyCurveResolved = true;
    }
    return keyCurve;
  }

  /** The key size; for EC keys the curve's, since rows saved before it was fixed hold a wrong one. */
  public Integer getKeyLength() {
    String curve = getKeyCurve();
    if (CURVE_P256.equals(curve)) {
      return 256;
    } else if ("P-384".equals(curve)) {
      return 384;
    } else if ("P-521".equals(curve)) {
      return 521;
    }
    return keyLength;
  }

  private String parseKeyCurve() {
    if (base64Encoding == null) {
      return null;
    }
    try {
      var algorithm = new X509CertificateHolder(Base64.decodeBase64(base64Encoding))
          .getSubjectPublicKeyInfo().getAlgorithm();
      if (!X9ObjectIdentifiers.id_ecPublicKey.equals(algorithm.getAlgorithm())
          || !(algorithm.getParameters() instanceof ASN1ObjectIdentifier curve)) {
        return null;
      }
      if (SECObjectIdentifiers.secp256r1.equals(curve)) {
        return CURVE_P256;
      } else if (SECObjectIdentifiers.secp384r1.equals(curve)) {
        return "P-384";
      } else if (SECObjectIdentifiers.secp521r1.equals(curve)) {
        return "P-521";
      }
      return curve.getId();
    } catch (IOException | RuntimeException e) {
      return null;
    }
  }

  public String extractCommonName(X509Certificate certificate) {
    String commonName = null;
    if (certificate.getSubjectDN().getName().contains("CN=")) {
      commonName = certificate.getSubjectDN().getName().split("CN=")[1].split(",")[0];
      return commonName.replaceAll("[^\\p{ASCII}]", "?");
    }
    return commonName;
  }

}
