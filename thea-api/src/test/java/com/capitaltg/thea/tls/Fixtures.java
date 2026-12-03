package com.capitaltg.thea.tls;

import java.util.HexFormat;

/** Server replies captured from live hosts in December 2026, in reply to the probe's ClientHello. */
final class Fixtures {

  private Fixtures() {
  }

  /** cloudflare.com, offered only X25519MLKEM768: HRR selecting it, then a ChangeCipherSpec. */
  static final byte[] CLOUDFLARE_HRR_X25519MLKEM768 = hex(
      "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c20fd488c62"
      + "e90cfda346ccbf13e7c4a92bca24548b5597f294fc10cc1c142d84c5130100000c002b000203040033000211ec1403"
      + "03000101");

  /** github.com, offered PQ groups then classic ones: HRR selecting classic x25519. */
  static final byte[] GITHUB_HRR_X25519 = hex(
      "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c20de573ba9"
      + "53138db23848a2425325447961e962d2fc2228a34a2f05043d6d36bd130100000c002b0002030400330002001d1403"
      + "03000101");

  /** tls-v1-2.badssl.com:1012 (TLS 1.2 only), and google.com offered only SecP384r1MLKEM1024. */
  static final byte[] HANDSHAKE_FAILURE_ALERT = hex("15030300020228");
  /** What certcheckerapp.com (AWS) sends when offered only post-quantum groups: warning close_notify. */
  static final byte[] CLOSE_NOTIFY_ALERT = hex("15030300020100");

  /**
   * tls-v1-2.badssl.com:1012 (TLS 1.2 only), offered PQ and classic groups plus TLS 1.2 suites:
   * an ordinary TLS 1.2 ServerHello choosing ECDHE-RSA-AES256-GCM-SHA384 (0xC030).
   */
  static final byte[] BADSSL_TLS12_SERVER_HELLO = hex(
      "160303004a02000046030387ee0f057eef1f14adaa6b585de4ebe3c808d642a8f63f3d4d7bf7730e493bbf20bbe035"
      + "2fdc778e66def4012db376a0acb394c4a18cd0693ae6e1b770f0196949c03000");

  /** Builds a HelloRetryRequest record like the captured ones, for the given session id and group. */
  static byte[] helloRetryRequest(byte[] sessionId, int cipherSuite, int group) {
    String body = "0303" + "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
        + String.format("%02x", sessionId.length) + HexFormat.of().formatHex(sessionId)
        + String.format("%04x", cipherSuite) + "00"
        + "000c" + "002b00020304" + "00330002" + String.format("%04x", group);
    int bodyLength = body.length() / 2;
    return hex("16" + "0303" + String.format("%04x", bodyLength + 4)
        + "02" + String.format("%06x", bodyLength) + body);
  }

  static byte[] hex(String hex) {
    return HexFormat.of().parseHex(hex);
  }
}
