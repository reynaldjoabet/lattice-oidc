package com.lattice.oidc.controllers;

import com.lattice.oidc.common.JsonHelpers;
import com.lattice.oidc.common.LatticeConfig;
import com.lattice.oidc.common.Requests;
import com.lattice.oidc.security.ObbCertValidator;
import jakarta.inject.Inject;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import play.mvc.Controller;
import play.mvc.Http;
import play.mvc.Result;

/** Diagnostics for deployments behind proxies; disabled unless lattice.test-endpoints.enabled. */
public final class TestController extends Controller {

  private final LatticeConfig config;
  private final Requests requests;
  private final ObbCertValidator obbCerts;

  @Inject
  public TestController(LatticeConfig config, Requests requests, ObbCertValidator obbCerts) {
    this.config = config;
    this.requests = requests;
    this.obbCerts = obbCerts;
  }

  /**
   * Returns the HTTP headers that this endpoint received, in JSON format (Authorization and Cookie
   * are redacted). Useful to check what a reverse proxy forwards.
   */
  public Result headers(Http.Request request) {
    if (!config.testEndpointsEnabled()) {
      return notFound();
    }
    Map<String, Object> out = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    request
        .getHeaders()
        .asMap()
        .forEach(
            (name, values) -> {
              boolean secret = isSensitiveHeader(name);
              List<String> shown = secret ? List.of("<redacted>") : values;
              out.put(name, shown.size() == 1 ? shown.get(0) : shown);
            });
    return ok(JsonHelpers.pretty(out))
        .as("application/json")
        .withHeader(CACHE_CONTROL, "no-store")
        .withHeader(PRAGMA, "no-cache");
  }

  private static boolean isSensitiveHeader(String name) {
    String lower = name.toLowerCase(java.util.Locale.ROOT);
    return lower.equals("authorization")
        || lower.equals("cookie")
        || lower.equals("dpop")
        || lower.equals("oauth-client-attestation")
        || lower.equals("oauth-client-attestation-pop")
        || lower.equals("x-client-cert")
        || lower.startsWith("x-ssl-cert")
        || lower.startsWith("client-cert")
        || lower.startsWith("x-forwarded-client-cert");
  }

  /**
   * Checks whether the root certificate of the certificate chain that consists of the presented
   * client certificate and intermediate certificates is a certificate issued by the authority of
   * Open Banking Brasil. The result is returned in JSON format.
   *
   * <p>Example, assuming certificates.pem includes a client certificate and intermediate
   * certificates:
   *
   * <pre>$ curl -k --key private.pem --cert certificates.pem https://example/api/test/obb</pre>
   */
  public Result obb(Http.Request request) {
    if (!config.testEndpointsEnabled()) {
      return notFound();
    }
    try {
      obbCerts.validate(requests.clientCertificateChain(request));
      return ok(JsonHelpers.pretty(Map.of("result", "succeeded")))
          .as("application/json")
          .withHeader(CACHE_CONTROL, "no-store");
    } catch (GeneralSecurityException e) {
      return ok(JsonHelpers.pretty(
              Map.of("result", "failed", "error_message", String.valueOf(e.getMessage()))))
          .as("application/json")
          .withHeader(CACHE_CONTROL, "no-store");
    }
  }
}
