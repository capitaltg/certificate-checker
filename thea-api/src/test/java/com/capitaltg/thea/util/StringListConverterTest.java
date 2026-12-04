package com.capitaltg.thea.util;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

class StringListConverterTest {

  private final StringListConverter converter = new StringListConverter();

  @Test
  void roundTripsLists() {
    for (List<String> list : List.of(List.<String>of(), List.of("X25519MLKEM768"), List.of("a", "b", "c"))) {
      assertThat(converter.convertToEntityAttribute(converter.convertToDatabaseColumn(list))).isEqualTo(list);
    }
  }

  @Test
  void keepsNullAsNull() {
    assertThat(converter.convertToDatabaseColumn(null)).isNull();
    assertThat(converter.convertToEntityAttribute(null)).isNull();
  }
}
