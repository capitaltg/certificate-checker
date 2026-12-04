package com.capitaltg.thea.certificates;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.entities.Certificate;
import com.capitaltg.thea.util.CertificateUtil;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Objects;

import org.junit.jupiter.api.Test;

class TrustAnchorManagerTest {

  @Test
  void findsAnchorsOfTheJdkTrustStoreByKeyIdentifier() throws Exception {
    TrustAnchorManager manager = TrustAnchorManager.singleton();
    List<X509Certificate> anchors = manager.getAllTrustedAnchors();
    List<String> skis = anchors.stream().map(CertificateUtil::getSubjectKeyIdentifier).filter(Objects::nonNull).toList();
    assertThat(skis).hasSizeGreaterThan(50);

    for (String ski : skis) {
      Certificate anchor = manager.findTrustedAnchor(ski).orElseThrow();
      assertThat(anchor.getSubjectKeyIdentifier()).isEqualTo(ski);
      assertThat(anchor.getKeyLength()).isPositive();
    }
    assertThat(skis.stream().map(ski -> manager.findTrustedAnchor(ski).orElseThrow().getKeyCurve()))
        .contains("P-256", "P-384");
    assertThat(manager.findTrustedAnchor("00")).isEmpty();
    assertThat(manager.findTrustedAnchor(null)).isEmpty();
  }
}
