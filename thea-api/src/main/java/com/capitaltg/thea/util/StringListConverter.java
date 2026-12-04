package com.capitaltg.thea.util;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

/** Stores a list of simple tokens (no commas) as one comma-separated column; null stays null. */
@Converter
public class StringListConverter implements AttributeConverter<List<String>, String> {

  @Override
  public String convertToDatabaseColumn(List<String> list) {
    return list == null ? null : String.join(",", list);
  }

  @Override
  public List<String> convertToEntityAttribute(String value) {
    if (value == null) {
      return null;
    }
    if (value.isEmpty()) {
      return new ArrayList<>();
    }
    return new ArrayList<>(Arrays.asList(value.split(",")));
  }
}
