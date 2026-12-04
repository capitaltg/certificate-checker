package com.capitaltg.thea.tls;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Builds a TLS 1.3 ClientHello record that offers the given groups but sends no key shares. A
 * TLS 1.3 server that supports one of the groups must answer with a HelloRetryRequest naming the
 * group it picked, which tells us what it supports without implementing any key exchange.
 */
public final class ClientHelloBuilder {

  static final int CONTENT_TYPE_HANDSHAKE = 22;
  static final int HANDSHAKE_CLIENT_HELLO = 1;
  static final int TLS_1_2 = 0x0303;
  static final int TLS_1_3 = 0x0304;

  static final int EXT_SERVER_NAME = 0x0000;
  static final int EXT_SUPPORTED_GROUPS = 0x000A;
  static final int EXT_SIGNATURE_ALGORITHMS = 0x000D;
  static final int EXT_SUPPORTED_VERSIONS = 0x002B;
  static final int EXT_PSK_KEY_EXCHANGE_MODES = 0x002D;
  static final int EXT_KEY_SHARE = 0x0033;

  /** TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256. */
  static final int[] TLS13_CIPHER_SUITES = {0x1301, 0x1302, 0x1303};

  /**
   * Common TLS 1.2 and older suites (ECDHE-ECDSA/RSA with AES-GCM, ChaCha20 and AES-CBC, then
   * plain RSA). Offered only to tell a server without TLS 1.3 apart from one that refused us:
   * such a server answers with an ordinary ServerHello instead of an alert.
   */
  static final int[] LEGACY_CIPHER_SUITES = {
      0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035};

  /**
   * ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, ed25519,
   * rsa_pss_rsae_sha256/384/512, rsa_pss_pss_sha256, rsa_pkcs1_sha256/384/512.
   */
  static final int[] SIGNATURE_ALGORITHMS = {
      0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0809, 0x0401, 0x0501, 0x0601};

  private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

  private ClientHelloBuilder() {
  }

  /**
   * @param serverName hostname for SNI; ignored for IP literals, which SNI does not allow
   * @param groups     groups to offer, most preferred first
   * @param random     32 random bytes
   * @param sessionId  legacy session id (32 bytes, for middlebox compatibility)
   * @param offerLegacySuites also offer {@link #LEGACY_CIPHER_SUITES} and TLS 1.2
   * @return a complete TLS record ready to write to the socket
   */
  public static byte[] build(String serverName, List<NamedGroup> groups, byte[] random, byte[] sessionId,
      boolean offerLegacySuites) {
    return build(serverName, groups, random, sessionId, offerLegacySuites, offerLegacySuites);
  }

  /**
   * @param offerTls12 list TLS 1.2 in supported_versions as well as TLS 1.3
   * @see #build(String, List, byte[], byte[], boolean)
   */
  public static byte[] build(String serverName, List<NamedGroup> groups, byte[] random, byte[] sessionId,
      boolean offerLegacySuites, boolean offerTls12) {
    if (random.length != 32) {
      throw new IllegalArgumentException("random must be 32 bytes");
    }
    if (sessionId.length > 32) {
      throw new IllegalArgumentException("session id must be at most 32 bytes");
    }
    if (groups.isEmpty()) {
      throw new IllegalArgumentException("at least one group is required");
    }

    Writer extensions = new Writer();
    String sniName = serverName == null ? "" : serverName.replaceAll("\\.+$", "");
    if (!sniName.isEmpty() && !isIpLiteral(sniName)) {
      byte[] name = sniName.getBytes(StandardCharsets.US_ASCII);
      Writer sni = new Writer();
      sni.u16(name.length + 3);   // server_name_list length
      sni.u8(0);                  // name_type host_name
      sni.u16(name.length);
      sni.bytes(name);
      extensions.extension(EXT_SERVER_NAME, sni.toByteArray());
    }

    Writer supportedGroups = new Writer();
    supportedGroups.u16(groups.size() * 2);
    groups.forEach(g -> supportedGroups.u16(g.code()));
    extensions.extension(EXT_SUPPORTED_GROUPS, supportedGroups.toByteArray());

    Writer signatureAlgorithms = new Writer();
    signatureAlgorithms.u16(SIGNATURE_ALGORITHMS.length * 2);
    for (int alg : SIGNATURE_ALGORITHMS) {
      signatureAlgorithms.u16(alg);
    }
    extensions.extension(EXT_SIGNATURE_ALGORITHMS, signatureAlgorithms.toByteArray());

    // Some TLS 1.2 servers hang up on a ClientHello that doesn't list TLS 1.2, instead of
    // answering. A TLS 1.3 server still has to pick 1.3.
    Writer supportedVersions = new Writer();
    supportedVersions.u8(offerTls12 ? 4 : 2);
    supportedVersions.u16(TLS_1_3);
    if (offerTls12) {
      supportedVersions.u16(TLS_1_2);
    }
    extensions.extension(EXT_SUPPORTED_VERSIONS, supportedVersions.toByteArray());

    // psk_dhe_ke; some servers refuse a TLS 1.3 ClientHello without it.
    extensions.extension(EXT_PSK_KEY_EXCHANGE_MODES, new byte[]{1, 1});

    // key_share with an empty client_shares list forces a HelloRetryRequest.
    extensions.extension(EXT_KEY_SHARE, new byte[]{0, 0});

    byte[] extensionBytes = extensions.toByteArray();

    Writer body = new Writer();
    body.u16(TLS_1_2);                       // legacy_version
    body.bytes(random);
    body.u8(sessionId.length);
    body.bytes(sessionId);
    int[] suites = offerLegacySuites ? concat(TLS13_CIPHER_SUITES, LEGACY_CIPHER_SUITES) : TLS13_CIPHER_SUITES;
    body.u16(suites.length * 2);
    for (int suite : suites) {
      body.u16(suite);
    }
    body.u8(1);                              // compression methods: null only
    body.u8(0);
    body.u16(extensionBytes.length);
    body.bytes(extensionBytes);
    byte[] bodyBytes = body.toByteArray();

    Writer handshake = new Writer();
    handshake.u8(HANDSHAKE_CLIENT_HELLO);
    handshake.u24(bodyBytes.length);
    handshake.bytes(bodyBytes);
    byte[] handshakeBytes = handshake.toByteArray();

    Writer record = new Writer();
    record.u8(CONTENT_TYPE_HANDSHAKE);
    record.u16(0x0301);                      // record version TLS 1.0, as browsers send
    record.u16(handshakeBytes.length);
    record.bytes(handshakeBytes);
    return record.toByteArray();
  }

  private static int[] concat(int[] a, int[] b) {
    int[] out = java.util.Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  static boolean isIpLiteral(String host) {
    return host.contains(":") || IPV4.matcher(host).matches();
  }

  private static final class Writer {
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    void u8(int v) {
      out.write(v & 0xFF);
    }

    void u16(int v) {
      u8(v >> 8);
      u8(v);
    }

    void u24(int v) {
      u8(v >> 16);
      u16(v);
    }

    void bytes(byte[] b) {
      out.writeBytes(b);
    }

    void extension(int type, byte[] data) {
      u16(type);
      u16(data.length);
      bytes(data);
    }

    byte[] toByteArray() {
      return out.toByteArray();
    }
  }
}
