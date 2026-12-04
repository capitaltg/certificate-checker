package com.capitaltg.thea.notices;

/**
 * Advice about a chain that does not make the check fail, e.g. an announced browser change that
 * will affect it.
 *
 * @param code    stable identifier, e.g. CHROME_P256_CA_DISTRUST
 * @param message what affects this chain and what to do about it
 * @param link    where to read more
 */
public record ChainNotice(String code, String message, String link) {
}
