package com.capitaltg.thea.tls;

import static com.capitaltg.thea.tls.Fixtures.hex;
import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.tls.ServerResponse.Kind;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

class ServerResponseParserTest {

  @Test
  void parsesHelloRetryRequestSelectingPostQuantumGroup() throws IOException {
    ServerResponse response = parse(Fixtures.CLOUDFLARE_HRR_X25519MLKEM768);
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
    assertThat(response.selectedGroup()).isEqualTo(0x11EC);
    assertThat(response.negotiatedTls13()).isTrue();
    assertThat(response.cipherSuite()).isEqualTo(0x1301);
    assertThat(response.sessionIdEcho()).hasSize(32).startsWith((byte) 0xFD, (byte) 0x48);
  }

  @Test
  void parsesCapturedTls12ServerHello() throws IOException {
    ServerResponse response = parse(Fixtures.BADSSL_TLS12_SERVER_HELLO);
    assertThat(response.kind()).isEqualTo(Kind.SERVER_HELLO);
    assertThat(response.selectedVersion()).isNull();
    assertThat(response.cipherSuite()).isEqualTo(0xC030);
  }

  @Test
  void parsesBuiltHelloRetryRequestFixture() throws IOException {
    byte[] sessionId = new byte[32];
    ServerResponse response = parse(Fixtures.helloRetryRequest(sessionId, 0x1302, 0x11ED));
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
    assertThat(response.selectedGroup()).isEqualTo(0x11ED);
    assertThat(response.cipherSuite()).isEqualTo(0x1302);
    assertThat(response.sessionIdEcho()).isEqualTo(sessionId);
  }

  @Test
  void parsesHelloRetryRequestSelectingClassicGroup() throws IOException {
    ServerResponse response = parse(Fixtures.GITHUB_HRR_X25519);
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
    assertThat(response.selectedGroup()).isEqualTo(0x001D);
  }

  @Test
  void parsesHandshakeFailureAlert() throws IOException {
    ServerResponse response = parse(Fixtures.HANDSHAKE_FAILURE_ALERT);
    assertThat(response.kind()).isEqualTo(Kind.ALERT);
    assertThat(response.alertDescription()).isEqualTo(ServerResponse.ALERT_HANDSHAKE_FAILURE);
  }

  @Test
  void parsesProtocolVersionAlert() throws IOException {
    ServerResponse response = parse(hex("15030100020246"));
    assertThat(response.kind()).isEqualTo(Kind.ALERT);
    assertThat(response.alertDescription()).isEqualTo(ServerResponse.ALERT_PROTOCOL_VERSION);
  }

  @Test
  void parsesTls12ServerHelloAsNotTls13() throws IOException {
    // ServerHello, TLS 1.2, ordinary random, empty session id, suite c02f, no extensions.
    String random = "11".repeat(32);
    ServerResponse response = parse(hex("160303002a" + "02000026" + "0303" + random + "00" + "c02f" + "00"));
    assertThat(response.kind()).isEqualTo(Kind.SERVER_HELLO);
    assertThat(response.negotiatedTls13()).isFalse();
    assertThat(response.selectedGroup()).isNull();
  }

  @Test
  void treatsADowngradedServerHelloAsUnexpected() throws IOException {
    // a TLS 1.3 server that negotiated TLS 1.2 marks the end of its random with DOWNGRD\x01
    String random = "11".repeat(24) + "444f574e47524401";
    assertThat(parse(hex("160303002a" + "02000026" + "0303" + random + "00" + "c02f" + "00")).kind())
        .isEqualTo(Kind.UNEXPECTED);
    String older = "11".repeat(24) + "444f574e47524400";
    assertThat(parse(hex("160303002a" + "02000026" + "0303" + older + "00" + "c02f" + "00")).kind())
        .isEqualTo(Kind.UNEXPECTED);
  }

  @Test
  void reassemblesHelloRetryRequestSplitAcrossRecords() throws IOException {
    byte[] whole = Fixtures.CLOUDFLARE_HRR_X25519MLKEM768;
    byte[] message = Arrays.copyOfRange(whole, 5, 5 + 0x58);
    byte[] first = Arrays.copyOfRange(message, 0, 30);
    byte[] second = Arrays.copyOfRange(message, 30, message.length);
    byte[] split = concat(record(22, first), record(22, second));

    ServerResponse response = parse(split);
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
    assertThat(response.selectedGroup()).isEqualTo(0x11EC);
  }

  @Test
  void skipsLeadingChangeCipherSpec() throws IOException {
    ServerResponse response = parse(concat(hex("140303000101"), Fixtures.CLOUDFLARE_HRR_X25519MLKEM768));
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
  }

  @Test
  void skipsWarningAlertsAndReportsCloseNotify() throws IOException {
    // warning-level unrecognized_name, then the real answer
    ServerResponse response = parse(concat(hex("15030300020170"), Fixtures.CLOUDFLARE_HRR_X25519MLKEM768));
    assertThat(response.kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);
    assertThat(parse(hex("15030300020100")).kind()).isEqualTo(Kind.CLOSE_NOTIFY);
    assertThat(parse(hex("15030300020200")).kind()).isEqualTo(Kind.CLOSE_NOTIFY);
    // user_canceled before close_notify is an abort, which proves nothing
    assertThat(parse(hex("1503030002015a15030300020100")).kind()).isEqualTo(Kind.CLOSED);
    assertThat(parse(hex("1503030003022800")).kind()).isEqualTo(Kind.UNEXPECTED);
  }

  @Test
  void rejectsMalformedServerHellos() {
    String sid = "20" + "00".repeat(32);
    String random = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
    String good = "0303" + random + sid + "1301" + "00" + "000c" + "002b00020304" + "0033000211ec";
    assertThat(ServerResponseParser.parseServerHello(hex(good)).kind()).isEqualTo(Kind.HELLO_RETRY_REQUEST);

    List<String> bad = List.of(
        "0302" + random + sid + "1301" + "00" + "000c" + "002b00020304" + "0033000211ec",          // HRR not 0x0303
        "0303" + random + sid + "1301" + "01" + "000c" + "002b00020304" + "0033000211ec",          // compression
        "0303" + random + sid + "1301" + "00" + "000d" + "002b0003030400" + "0033000211ec",        // long supported_versions
        "0303" + random + sid + "1301" + "00" + "000e" + "002b00020304" + "00330004" + "11ec0000", // long HRR key_share
        "0303" + random + sid + "1301" + "00" + "0012" + "002b00020304" + "0033000211ec" + "0033000211ec", // duplicate
        good + "00",                                                                                 // trailing byte
        "0304" + random + sid + "1301" + "00" + "000c" + "002b00020304" + "0033000211ec");          // bad legacy version
    for (String body : bad) {
      assertThat(ServerResponseParser.parseServerHello(hex(body)).kind()).as(body).isEqualTo(Kind.UNEXPECTED);
    }
  }

  @Test
  void reportsClosedConnection() throws IOException {
    assertThat(parse(new byte[0]).kind()).isEqualTo(Kind.CLOSED);
    assertThat(parse(Arrays.copyOf(Fixtures.CLOUDFLARE_HRR_X25519MLKEM768, 40)).kind()).isEqualTo(Kind.CLOSED);
  }

  @Test
  void reportsUnexpectedForNonTlsReplies() throws IOException {
    assertThat(parse("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes()).kind()).isEqualTo(Kind.UNEXPECTED);
    // Handshake message that is not a ServerHello (Certificate).
    assertThat(parse(hex("16030300080b000004000000ff")).kind()).isEqualTo(Kind.UNEXPECTED);
    // ServerHello whose extensions length overruns the message.
    String random = "11".repeat(32);
    assertThat(parse(hex("160303002c" + "02000028" + "0303" + random + "00" + "1301" + "00" + "00ff")).kind())
        .isEqualTo(Kind.UNEXPECTED);
  }

  private static ServerResponse parse(byte[] bytes) throws IOException {
    return ServerResponseParser.parse(new ByteArrayInputStream(bytes));
  }

  private static byte[] record(int type, byte[] payload) {
    byte[] header = {(byte) type, 3, 3, (byte) (payload.length >> 8), (byte) payload.length};
    return concat(header, payload);
  }

  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }
}
