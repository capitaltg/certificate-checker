package com.capitaltg.thea.entities;

import com.capitaltg.thea.util.StringListConverter;

import java.util.ArrayList;
import java.util.List;

import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/**
 * Result of the post-quantum key exchange probe. Stored with the chain; every column is nullable
 * so that Hibernate can add them to tables that already hold rows.
 */
@Embeddable
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class PostQuantumResult {

  // Plain varchar rather than a native enum/check constraint, which ddl-auto=update would never
  // widen if a status were added later.
  @Enumerated(EnumType.STRING)
  @JdbcTypeCode(SqlTypes.VARCHAR)
  @Column(name = "pq_status", length = 16)
  PostQuantumStatus status;

  @Column(name = "pq_tls13_supported")
  Boolean tls13Supported;

  /** IANA names of the post-quantum hybrid groups the server accepted. */
  @Column(name = "pq_supported_groups")
  @Convert(converter = StringListConverter.class)
  List<String> supportedGroups = new ArrayList<>();

  /** IANA name of the group the server picked when offered post-quantum and classic groups. */
  @Column(name = "pq_preferred_group", length = 32)
  String preferredGroup;

  public static PostQuantumResult unknown() {
    return new PostQuantumResult(PostQuantumStatus.UNKNOWN, null, new ArrayList<>(), null);
  }
}
