package com.capitaltg.thea.tls;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

/**
 * Reads the server's first handshake message or alert after a ClientHello. It only parses what
 * the probe needs: whether the reply is a HelloRetryRequest, and the version and group it picked.
 */
public final class ServerResponseParser {

  /** The fixed ServerHello.random value that marks a HelloRetryRequest (RFC 8446, 4.1.3). */
  static final byte[] HELLO_RETRY_REQUEST_RANDOM = HexFormat.of().parseHex(
      "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

  static final int CONTENT_TYPE_CHANGE_CIPHER_SPEC = 20;
  static final int CONTENT_TYPE_ALERT = 21;
  static final int CONTENT_TYPE_HANDSHAKE = 22;
  static final int HANDSHAKE_SERVER_HELLO = 2;
  static final int ALERT_LEVEL_FATAL = 2;
  static final int ALERT_CLOSE_NOTIFY = 0;
  static final int ALERT_USER_CANCELED = 90;

  private static final int MAX_RECORD_LENGTH = 16384 + 2048;
  private static final int MAX_RECORDS = 8;

  private ServerResponseParser() {
  }

  public static ServerResponse parse(InputStream in) throws IOException {
    ByteArrayOutputStream handshake = new ByteArrayOutputStream();
    boolean canceled = false;
    for (int i = 0; i < MAX_RECORDS; i++) {
      byte[] header = in.readNBytes(5);
      if (header.length < 5) {
        return ServerResponse.of(ServerResponse.Kind.CLOSED);
      }
      int type = header[0] & 0xFF;
      int major = header[1] & 0xFF;
      int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);
      if (major != 3 || length > MAX_RECORD_LENGTH) {
        return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
      }
      byte[] payload = in.readNBytes(length);
      if (payload.length < length) {
        return ServerResponse.of(ServerResponse.Kind.CLOSED);
      }

      switch (type) {
        case CONTENT_TYPE_ALERT -> {
          if (payload.length != 2) {
            return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
          }
          int level = payload[0] & 0xFF;
          int description = payload[1] & 0xFF;
          if (description == ALERT_CLOSE_NOTIFY) {
            // user_canceled then close_notify is an aborted handshake, not a refusal (RFC 8446 6.1)
            return ServerResponse.of(canceled ? ServerResponse.Kind.CLOSED : ServerResponse.Kind.CLOSE_NOTIFY);
          }
          canceled |= description == ALERT_USER_CANCELED;
          if (level == ALERT_LEVEL_FATAL) {
            return ServerResponse.alert(description);
          }
          // A warning (e.g. unrecognized_name from older servers): the handshake carries on.
        }
        case CONTENT_TYPE_CHANGE_CIPHER_SPEC -> {
          // middlebox-compatibility noise; skip it
        }
        case CONTENT_TYPE_HANDSHAKE -> {
          handshake.writeBytes(payload);
          byte[] buffered = handshake.toByteArray();
          if (buffered.length >= 4) {
            if ((buffered[0] & 0xFF) != HANDSHAKE_SERVER_HELLO) {
              return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
            }
            int messageLength = ((buffered[1] & 0xFF) << 16) | ((buffered[2] & 0xFF) << 8) | (buffered[3] & 0xFF);
            if (buffered.length >= 4 + messageLength) {
              return parseServerHello(Arrays.copyOfRange(buffered, 4, 4 + messageLength));
            }
          }
        }
        default -> {
          return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
        }
      }
    }
    return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
  }

  /**
   * Parses a ServerHello body (without the 4-byte handshake header). Anything malformed, including
   * duplicate extensions or trailing bytes, gives UNEXPECTED so it never counts as evidence.
   */
  /** The last 8 bytes of a ServerHello.random from a TLS 1.3 server that negotiated TLS 1.2 or older. */
  private static final byte[] DOWNGRADE_TLS12 = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};
  private static final byte[] DOWNGRADE_TLS11 = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00};

  private static boolean isDowngrade(byte[] random) {
    byte[] tail = Arrays.copyOfRange(random, 24, 32);
    return Arrays.equals(tail, DOWNGRADE_TLS12) || Arrays.equals(tail, DOWNGRADE_TLS11);
  }

  static ServerResponse parseServerHello(byte[] body) {
    try {
      ByteBuffer buf = ByteBuffer.wrap(body);
      int legacyVersion = buf.getShort() & 0xFFFF;
      byte[] random = new byte[32];
      buf.get(random);
      byte[] sessionIdEcho = new byte[buf.get() & 0xFF];
      if (sessionIdEcho.length > 32) {
        return unexpected();
      }
      buf.get(sessionIdEcho);
      int cipherSuite = buf.getShort() & 0xFFFF;
      int compression = buf.get() & 0xFF;
      boolean retryRequest = Arrays.equals(random, HELLO_RETRY_REQUEST_RANDOM);
      if (!retryRequest && isDowngrade(random)) {
        // A TLS 1.3 server answering with an older version (RFC 8446, 4.1.3): proves nothing.
        return unexpected();
      }
      if (compression != 0 || legacyVersion < 0x0301 || legacyVersion > ClientHelloBuilder.TLS_1_2
          || (retryRequest && legacyVersion != ClientHelloBuilder.TLS_1_2)) {
        return unexpected();
      }

      Integer selectedVersion = null;
      Integer selectedGroup = null;
      if (buf.hasRemaining()) {
        ByteBuffer extensions = slice(buf, buf.getShort() & 0xFFFF);
        Set<Integer> seen = new HashSet<>();
        while (extensions.hasRemaining()) {
          int extType = extensions.getShort() & 0xFFFF;
          ByteBuffer data = slice(extensions, extensions.getShort() & 0xFFFF);
          if (!seen.add(extType)) {
            return unexpected();
          }
          if (extType == ClientHelloBuilder.EXT_SUPPORTED_VERSIONS) {
            if (data.remaining() != 2) {
              return unexpected();
            }
            selectedVersion = data.getShort() & 0xFFFF;
          } else if (extType == ClientHelloBuilder.EXT_KEY_SHARE && retryRequest) {
            if (data.remaining() != 2) {
              return unexpected();
            }
            selectedGroup = data.getShort() & 0xFFFF;
          }
        }
      }
      if (buf.hasRemaining()) {
        return unexpected();
      }

      ServerResponse.Kind kind = retryRequest ? ServerResponse.Kind.HELLO_RETRY_REQUEST : ServerResponse.Kind.SERVER_HELLO;
      return new ServerResponse(kind, selectedGroup, selectedVersion, null, sessionIdEcho, cipherSuite);
    } catch (BufferUnderflowException | IllegalArgumentException | IndexOutOfBoundsException e) {
      return unexpected();
    }
  }

  private static ServerResponse unexpected() {
    return ServerResponse.of(ServerResponse.Kind.UNEXPECTED);
  }

  private static void skip(ByteBuffer buf, int n) {
    if (n > buf.remaining()) {
      throw new BufferUnderflowException();
    }
    buf.position(buf.position() + n);
  }

  private static ByteBuffer slice(ByteBuffer buf, int length) {
    if (length > buf.remaining()) {
      throw new BufferUnderflowException();
    }
    ByteBuffer slice = buf.slice(buf.position(), length);
    skip(buf, length);
    return slice;
  }
}
