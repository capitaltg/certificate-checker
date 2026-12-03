package com.capitaltg.thea.tls;

/**
 * What the server sent back first in reply to the probe's ClientHello.
 *
 * @param kind             what kind of message it was
 * @param selectedGroup    the key_share group the server picked, or null
 * @param selectedVersion  the supported_versions value the server picked, or null
 * @param alertDescription the alert description code, or null
 * @param sessionIdEcho    the legacy_session_id_echo of a ServerHello, or null
 * @param cipherSuite      the cipher suite of a ServerHello, or null
 */
public record ServerResponse(Kind kind, Integer selectedGroup, Integer selectedVersion, Integer alertDescription,
    byte[] sessionIdEcho, Integer cipherSuite) {

  public enum Kind {
    HELLO_RETRY_REQUEST,
    SERVER_HELLO,
    /** A fatal alert. Warnings are skipped and close_notify is CLOSE_NOTIFY. */
    ALERT,
    /**
     * The server answered with a close_notify alert. Some servers (e.g. AWS load balancers) refuse
     * a ClientHello this way instead of with handshake_failure.
     */
    CLOSE_NOTIFY,
    /** The server closed the connection without answering. */
    CLOSED,
    /** Anything we could not make sense of, e.g. a plain-HTTP reply or an invalid ServerHello. */
    UNEXPECTED
  }

  static final int ALERT_HANDSHAKE_FAILURE = 40;
  static final int ALERT_PROTOCOL_VERSION = 70;
  static final int ALERT_INSUFFICIENT_SECURITY = 71;
  static final int ALERT_ILLEGAL_PARAMETER = 47;

  static ServerResponse alert(int description) {
    return new ServerResponse(Kind.ALERT, null, null, description, null, null);
  }

  static ServerResponse of(Kind kind) {
    return new ServerResponse(kind, null, null, null, null, null);
  }

  public boolean negotiatedTls13() {
    return selectedVersion != null && selectedVersion == ClientHelloBuilder.TLS_1_3;
  }
}
