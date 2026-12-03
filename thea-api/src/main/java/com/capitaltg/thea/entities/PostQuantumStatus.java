package com.capitaltg.thea.entities;

/** Whether a TLS endpoint protects its key exchange against future quantum attacks. */
public enum PostQuantumStatus {
  /** Supports a post-quantum hybrid group and picks it when the client offers one. */
  READY,
  /** Supports a post-quantum hybrid group but prefers a classic one. */
  PARTIAL,
  /** No TLS 1.3, or no post-quantum hybrid group. */
  NOT_READY,
  /** The probe could not get a definite answer, e.g. it timed out. */
  UNKNOWN
}
