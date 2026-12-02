package com.capitaltg.thea;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.services.CertificateService;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * Boots the full application against the in-memory H2 database and checks that
 * the trusted anchor certificates were loaded at startup.
 */
@SpringBootTest
class TheaServerTest {

  @Autowired
  CertificateService certificateService;

  @Test
  void contextLoadsAndTrustAnchorsAreAvailable() throws Exception {
    assertThat(certificateService.getTrustedAnchorCertificates()).isNotEmpty();
  }
}
