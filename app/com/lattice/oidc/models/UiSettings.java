package com.lattice.oidc.models;

import com.typesafe.config.Config;
import java.util.Optional;
import play.libs.typedmap.TypedKey;
import play.mvc.Http;

/**
 * Branding of the end-user pages, from {@code lattice.ui}, and whether password sign-in offers
 * "keep me signed in" ({@code lattice.session.remember-me.enabled}). Read by the page templates.
 */
public record UiSettings(
    String brandName,
    Optional<String> privacyUrl,
    Optional<String> termsUrl,
    Optional<String> helpUrl,
    boolean rememberMe) {

  /** Request attribute under which {@code UiFilter} provides the settings to templates. */
  public static final TypedKey<UiSettings> KEY = TypedKey.create("uiSettings");

  /** Used when a page is rendered for a request that did not pass through the filters. */
  public static final UiSettings DEFAULT =
      new UiSettings("Lattice", Optional.empty(), Optional.empty(), Optional.empty(), false);

  public static UiSettings from(Config root) {
    Config ui = root.getConfig("lattice.ui");
    return new UiSettings(
        ui.getString("brand-name"),
        safeLink(ui, "privacy-url"),
        safeLink(ui, "terms-url"),
        safeLink(ui, "help-url"),
        root.getBoolean("lattice.session.remember-me.enabled"));
  }

  public static UiSettings of(Http.RequestHeader request) {
    return request.attrs().getOptional(KEY).orElse(DEFAULT);
  }

  public boolean hasFooterLinks() {
    return privacyUrl.isPresent() || termsUrl.isPresent() || helpUrl.isPresent();
  }

  private static Optional<String> safeLink(Config config, String path) {
    String value = config.getString(path).trim();
    if (value.isEmpty()) {
      return Optional.empty();
    }
    if (value.startsWith("/") && !value.startsWith("//")) {
      return Optional.of(value);
    }
    try {
      java.net.URI uri = java.net.URI.create(value);
      String scheme = uri.getScheme();
      if (scheme != null
          && (scheme.equalsIgnoreCase("https") || scheme.equalsIgnoreCase("http"))
          && uri.getHost() != null) {
        return Optional.of(value);
      }
    } catch (IllegalArgumentException e) {
      // Fall through to empty.
    }
    return Optional.empty();
  }
}
