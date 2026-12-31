package com.lattice.oidc.common;

import com.typesafe.config.Config;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Fail-fast validation run at startup in production mode ({@code environment.isProd()}). Refuses
 * development defaults, weak or shared secrets, and insecure transport settings so misconfigured
 * deployments stop immediately instead of serving traffic unsafely.
 */
public final class ProductionChecks {

  static final int MIN_SECRET_LENGTH = 32;
  private static final String DEFAULT_RS_SECRET = "rs0-secret";

  private ProductionChecks() {}

  /** Checks {@code config} and throws {@link IllegalStateException} listing every violation. */
  public static void verify(Config config) {
    List<String> problems = problems(config);
    if (!problems.isEmpty()) {
      throw new IllegalStateException(
          "Refusing to start in production with unsafe configuration:\n  - "
              + String.join("\n  - ", problems));
    }
  }

  /** Every production configuration problem found in {@code config} (empty when valid). */
  public static List<String> problems(Config config) {
    List<String> problems = new ArrayList<>();
    LatticeConfig lattice = new LatticeConfig(config);
    String appSecret =
        config.hasPath("play.http.secret.key") ? config.getString("play.http.secret.key") : "";

    if (lattice.demoUsers()) {
      problems.add("lattice.demo-users must be false in production");
    }
    if (lattice.testEndpointsEnabled()) {
      problems.add("lattice.test-endpoints.enabled must be false in production");
    }
    if (lattice.outboundAllowPrivateAddresses()) {
      problems.add("lattice.outbound.allow-private-addresses must be false in production");
    }
    if (!config.getBoolean("play.http.session.secure")) {
      problems.add("play.http.session.secure must be true in production");
    }
    if (lattice.publicBaseUrl().isEmpty() || !isHttpsUrl(lattice.publicBaseUrl().get())) {
      problems.add(
          "lattice.public-base-url must be set to an https:// URL in production (PUBLIC_BASE_URL)");
    }

    String pairwise = config.getString("lattice.pairwise-secret").trim();
    if (pairwise.length() < MIN_SECRET_LENGTH) {
      problems.add(
          "lattice.pairwise-secret must be set to at least "
              + MIN_SECRET_LENGTH
              + " characters in production (PAIRWISE_SECRET)");
    } else if (!appSecret.isEmpty() && pairwise.equals(appSecret)) {
      problems.add("lattice.pairwise-secret must be distinct from play.http.secret.key");
    }

    String secondFactorKey = config.getString("lattice.second-factor.encryption-key").trim();
    if (secondFactorKey.length() < MIN_SECRET_LENGTH) {
      problems.add(
          "lattice.second-factor.encryption-key must be set to at least "
              + MIN_SECRET_LENGTH
              + " characters in production (SECOND_FACTOR_ENCRYPTION_KEY)");
    } else if (!appSecret.isEmpty() && secondFactorKey.equals(appSecret)) {
      problems.add(
          "lattice.second-factor.encryption-key must be distinct from play.http.secret.key");
    }

    for (LatticeConfig.ResourceServer rs : lattice.resourceServers()) {
      if (DEFAULT_RS_SECRET.equals(rs.secret()) || rs.secret().length() < MIN_SECRET_LENGTH) {
        problems.add(
            "lattice.resource-servers (id "
                + rs.id()
                + ") must not use the default secret and must be at least "
                + MIN_SECRET_LENGTH
                + " characters");
      }
    }

    if (config.getBoolean("lattice.ldap.enabled")) {
      String ldapUrl = config.getString("lattice.ldap.url").trim().toLowerCase(Locale.ROOT);
      boolean startTls = config.getBoolean("lattice.ldap.start-tls");
      if (ldapUrl.startsWith("ldap://") && !startTls) {
        problems.add("lattice.ldap.url uses cleartext ldap:// without lattice.ldap.start-tls=true");
      }
    }

    LatticeConfig.Ciba ciba = lattice.ciba();
    if (ciba.mode() == LatticeConfig.CibaMode.ASYNC
        && ciba.callbackSecret().map(String::length).orElse(0) < MIN_SECRET_LENGTH) {
      problems.add(
          "lattice.ciba.callback-secret must be set to at least "
              + MIN_SECRET_LENGTH
              + " characters when lattice.ciba.mode=async (CIBA_CALLBACK_SECRET)");
    }
    if (ciba.mode() != LatticeConfig.CibaMode.BUILTIN
        && ciba.baseUrl().toLowerCase(Locale.ROOT).contains("cibasim.authlete.com")) {
      problems.add(
          "lattice.ciba.mode="
              + ciba.mode().name().toLowerCase(Locale.ROOT)
              + " cannot use Authlete's public simulator (cibasim.authlete.com) in production; use"
              + " mode=builtin or configure your own authentication device");
    }

    if (config.getBoolean("lattice.metrics.enabled")
        && config.getString("lattice.metrics.token").trim().isEmpty()) {
      problems.add("lattice.metrics.token must be set when lattice.metrics.enabled=true");
    }

    if ("localhost".equalsIgnoreCase(lattice.passkeys().rpId())) {
      problems.add("lattice.passkeys.rp-id must not be localhost in production (PASSKEYS_RP_ID)");
    }
    for (String origin : lattice.passkeys().origins()) {
      if (!isHttpsUrl(origin)) {
        problems.add("lattice.passkeys.origins must contain only https:// origins: " + origin);
      }
    }

    if (config.hasPath("play.filters.hosts.allowed")) {
      for (String host : config.getStringList("play.filters.hosts.allowed")) {
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.equals(".") || h.equals("localhost") || h.equals("127.0.0.1")) {
          problems.add("play.filters.hosts.allowed must not allow '" + host + "' in production");
        }
      }
    }

    return List.copyOf(problems);
  }

  private static boolean isHttpsUrl(String value) {
    try {
      URI uri = URI.create(value);
      return "https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }
}
