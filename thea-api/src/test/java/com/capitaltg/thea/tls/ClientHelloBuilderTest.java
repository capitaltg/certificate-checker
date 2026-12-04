package com.capitaltg.thea.tls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class ClientHelloBuilderTest {

  private static final byte[] RANDOM = filled(32, 0x11);
  private static final byte[] SESSION_ID = filled(32, 0x22);

  @Test
  void buildsAWellFormedTls13ClientHello() {
    byte[] record = ClientHelloBuilder.build("example.com",
        List.of(NamedGroup.X25519MLKEM768, NamedGroup.X25519), RANDOM, SESSION_ID, false);
    ByteBuffer buf = ByteBuffer.wrap(record);

    assertThat(buf.get()).isEqualTo((byte) 22);                       // handshake record
    assertThat(buf.getShort()).isEqualTo((short) 0x0301);
    assertThat(buf.getShort() & 0xFFFF).isEqualTo(record.length - 5);
    assertThat(buf.get()).isEqualTo((byte) 1);                        // ClientHello
    int handshakeLength = (buf.get() & 0xFF) << 16 | (buf.getShort() & 0xFFFF);
    assertThat(handshakeLength).isEqualTo(record.length - 9);
    assertThat(buf.getShort()).isEqualTo((short) 0x0303);             // legacy_version

    byte[] random = new byte[32];
    buf.get(random);
    assertThat(random).isEqualTo(RANDOM);
    byte[] sessionId = new byte[buf.get()];
    buf.get(sessionId);
    assertThat(sessionId).isEqualTo(SESSION_ID);

    int suitesLength = buf.getShort();
    List<Integer> suites = new ArrayList<>();
    for (int i = 0; i < suitesLength / 2; i++) {
      suites.add(buf.getShort() & 0xFFFF);
    }
    assertThat(suites).containsExactly(0x1301, 0x1302, 0x1303);
    assertThat(buf.get()).isEqualTo((byte) 1);
    assertThat(buf.get()).isEqualTo((byte) 0);

    Map<Integer, byte[]> extensions = extensions(buf);
    assertThat(buf.hasRemaining()).isFalse();

    assertThat(extensions.keySet()).containsExactly(0x0000, 0x000A, 0x000D, 0x002B, 0x002D, 0x0033);
    assertThat(extensions.get(0x002B)).containsExactly(2, 3, 4);            // TLS 1.3 only
    assertThat(extensions.get(0x0033)).containsExactly(0, 0);               // no key shares
    assertThat(extensions.get(0x000A)).containsExactly(0, 4, 0x11, 0xEC, 0x00, 0x1D);
    assertThat(extensions.get(0x002D)).containsExactly(1, 1);

    byte[] sni = extensions.get(0x0000);
    assertThat(new String(sni, 5, sni.length - 5, StandardCharsets.US_ASCII)).isEqualTo("example.com");
    assertThat(ByteBuffer.wrap(sni).getShort()).isEqualTo((short) (sni.length - 2));

    byte[] sigs = extensions.get(0x000D);
    assertThat(ByteBuffer.wrap(sigs).getShort()).isEqualTo((short) (sigs.length - 2));
  }

  @Test
  void leavesOutSniForIpAddresses() {
    for (String host : List.of("192.0.2.1", "2001:db8::1")) {
      byte[] record = ClientHelloBuilder.build(host, List.of(NamedGroup.X25519), RANDOM, SESSION_ID, false);
      ByteBuffer buf = ByteBuffer.wrap(record, 9 + 2 + 32, record.length - 43);
      buf.position(buf.position() + 1 + buf.get(buf.position()));  // session id
      buf.position(buf.position() + 2 + buf.getShort(buf.position()));  // suites
      buf.position(buf.position() + 2);                            // compression
      assertThat(extensions(buf)).doesNotContainKey(0x0000);
    }
  }

  @Test
  void offersLegacySuitesAfterTls13OnesWhenAsked() {
    byte[] record = ClientHelloBuilder.build("example.com", List.of(NamedGroup.X25519), RANDOM, SESSION_ID, true);
    ByteBuffer buf = ByteBuffer.wrap(record);
    buf.position(9 + 2 + 32 + 1 + 32);
    int count = (buf.getShort() & 0xFFFF) / 2;
    List<Integer> suites = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      suites.add(buf.getShort() & 0xFFFF);
    }
    assertThat(suites.subList(0, 3)).containsExactly(0x1301, 0x1302, 0x1303);
    assertThat(suites).contains(0xC02F, 0xC030, 0x009C).hasSize(3 + ClientHelloBuilder.LEGACY_CIPHER_SUITES.length);
    // and TLS 1.2 after TLS 1.3, since some TLS 1.2 servers hang up on a ClientHello without it
    byte[] supportedVersions = {0x00, 0x2B, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03};
    assertThat(indexOf(record, supportedVersions)).isPositive();
  }

  private static int indexOf(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i <= haystack.length - needle.length; i++) {
      for (int j = 0; j < needle.length; j++) {
        if (haystack[i + j] != needle[j]) {
          continue outer;
        }
      }
      return i;
    }
    return -1;
  }

  @Test
  void stripsTrailingDotFromSni() {
    byte[] record = ClientHelloBuilder.build("example.com.", List.of(NamedGroup.X25519), RANDOM, SESSION_ID, false);
    String text = new String(record, StandardCharsets.US_ASCII);
    assertThat(text).contains("example.com").doesNotContain("example.com.");
  }

  @Test
  void rejectsBadArguments() {
    assertThatThrownBy(() -> ClientHelloBuilder.build("a", List.of(), RANDOM, SESSION_ID, false))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> ClientHelloBuilder.build("a", List.of(NamedGroup.X25519), new byte[31], SESSION_ID, false))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private static Map<Integer, byte[]> extensions(ByteBuffer buf) {
    int length = buf.getShort() & 0xFFFF;
    int end = buf.position() + length;
    Map<Integer, byte[]> extensions = new LinkedHashMap<>();
    while (buf.position() < end) {
      int type = buf.getShort() & 0xFFFF;
      byte[] data = new byte[buf.getShort() & 0xFFFF];
      buf.get(data);
      extensions.put(type, data);
    }
    return extensions;
  }

  private static byte[] filled(int length, int value) {
    byte[] b = new byte[length];
    Arrays.fill(b, (byte) value);
    return b;
  }
}
