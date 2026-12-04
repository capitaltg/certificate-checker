package com.capitaltg.thea.entities;

import static org.assertj.core.api.Assertions.assertThat;

import com.capitaltg.thea.repositories.CertificateChainRepository;

import java.util.ArrayList;
import java.util.List;

import org.hibernate.SessionFactory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

/** Saves and reloads chains through Hibernate against the in-memory test database. */
@SpringBootTest
class PostQuantumPersistenceTest {

  @Autowired
  CertificateChainRepository repository;

  @Autowired
  SessionFactory sessionFactory;

  @Test
  void storesAndReloadsEachStatus() {
    for (PostQuantumStatus status : PostQuantumStatus.values()) {
      PostQuantumResult result = new PostQuantumResult(status, true,
          new ArrayList<>(List.of("X25519MLKEM768", "SecP256r1MLKEM768")), "x25519");
      CertificateChain loaded = repository.findById((long) save(result).getCertificateChainId()).orElseThrow();
      assertThat(loaded.getPostQuantum()).usingRecursiveComparison().isEqualTo(result);
    }
  }

  @Test
  void storesEmptyGroupListAndNulls() {
    PostQuantumResult result = PostQuantumResult.unknown();
    CertificateChain loaded = repository.findById((long) save(result).getCertificateChainId()).orElseThrow();
    assertThat(loaded.getPostQuantum().getStatus()).isEqualTo(PostQuantumStatus.UNKNOWN);
    assertThat(loaded.getPostQuantum().getSupportedGroups()).isEmpty();
    assertThat(loaded.getPostQuantum().getTls13Supported()).isNull();
  }

  @Test
  void chainsWithoutAResultReloadWithNull() {
    CertificateChain loaded = repository.findById((long) save(null).getCertificateChainId()).orElseThrow();
    assertThat(loaded.getPostQuantum()).isNull();
  }

  private CertificateChain save(PostQuantumResult result) {
    CertificateChain chain = new CertificateChain();
    chain.setHostname("pq.example");
    chain.setCertificates(new ArrayList<>());
    chain.setPostQuantum(result);
    try (var session = sessionFactory.openSession()) {
      session.beginTransaction();
      session.persist(chain);
      session.getTransaction().commit();
    }
    return chain;
  }
}
