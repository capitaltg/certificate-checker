package com.capitaltg.thea.tls;

import java.util.Arrays;

/**
 * TLS NamedGroup codepoints used by the post-quantum probe. Names match the IANA registry.
 */
public enum NamedGroup {

  SECP256R1(0x0017, false),
  SECP384R1(0x0018, false),
  X25519(0x001D, false),
  SECP256R1MLKEM768(0x11EB, true),
  X25519MLKEM768(0x11EC, true),
  SECP384R1MLKEM1024(0x11ED, true);

  private final int code;
  private final boolean postQuantum;

  NamedGroup(int code, boolean postQuantum) {
    this.code = code;
    this.postQuantum = postQuantum;
  }

  public int code() {
    return code;
  }

  public boolean isPostQuantum() {
    return postQuantum;
  }

  /** The IANA name, e.g. X25519MLKEM768 or secp256r1. */
  public String ianaName() {
    return switch (this) {
      case SECP256R1 -> "secp256r1";
      case SECP384R1 -> "secp384r1";
      case X25519 -> "x25519";
      case SECP256R1MLKEM768 -> "SecP256r1MLKEM768";
      case X25519MLKEM768 -> "X25519MLKEM768";
      case SECP384R1MLKEM1024 -> "SecP384r1MLKEM1024";
    };
  }

  /** The IANA name for a codepoint, or its hex form if it is not one we know. */
  public static String nameOf(int code) {
    return Arrays.stream(values())
        .filter(g -> g.code == code)
        .map(NamedGroup::ianaName)
        .findFirst()
        .orElse(String.format("0x%04X", code));
  }

  public static boolean isPostQuantum(int code) {
    return Arrays.stream(values()).anyMatch(g -> g.code == code && g.postQuantum);
  }
}
