package com.lattice.oidc;

import static com.lattice.oidc.OidcTestSupport.app;
import static com.lattice.oidc.OidcTestSupport.get;
import static com.lattice.oidc.OidcTestSupport.post;
import static com.lattice.oidc.OidcTestSupport.route;
import static com.lattice.oidc.OidcTestSupport.withCsrf;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static play.test.Helpers.contentAsString;

import com.authlete.common.api.AuthleteApi;
import com.authlete.common.dto.Client;
import com.authlete.common.dto.IntrospectionRequest;
import com.authlete.common.dto.IntrospectionResponse;
import com.authlete.common.dto.ServiceConfigurationRequest;
import com.authlete.common.dto.StandardIntrospectionRequest;
import com.authlete.common.dto.StandardIntrospectionResponse;
import com.lattice.oidc.client.AuthleteHealth;
import com.lattice.oidc.client.FakeAuthleteApi;
import com.lattice.oidc.client.TestSettings;
import com.lattice.oidc.client.resilience.ResilienceConfig;
import com.lattice.oidc.client.resilience.ResilientAuthleteApi;
import com.lattice.oidc.common.ProductionChecks;
import com.lattice.oidc.handlers.FakeObbDirectory;
import com.lattice.oidc.handlers.FakeUpstreamProvider;
import com.lattice.oidc.security.ObbTestPki;
import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Test;
import play.Application;
import play.mvc.Http;
import play.mvc.Result;
import play.test.Helpers;

/** Regression tests for production-readiness security, config validation, and resilience fixes. */
public class ProductionHardeningTest {

  private static Config validProdConfig(Map<String, Object> overrides) {
    Map<String, Object> values = new HashMap<>();
    values.put("play.http.secret.key", "a".repeat(48));
    values.put("play.http.session.secure", true);
    values.put("play.filters.hosts.allowed", List.of("login.example.com"));
    values.put("lattice.demo-users", false);
    values.put("lattice.test-endpoints.enabled", false);
    values.put("lattice.outbound.allow-private-addresses", false);
    values.put("lattice.public-base-url", "https://login.example.com");
    values.put("lattice.pairwise-secret", "b".repeat(48));
    values.put("lattice.second-factor.encryption-key", "c".repeat(48));
    values.put(
        "lattice.resource-servers",
        List.of(Map.of("id", "rs0", "secret", "d".repeat(48), "uri", "https://rs0.example.com")));
    values.put("lattice.ciba.mode", "builtin");
    values.put("lattice.metrics.enabled", true);
    values.put("lattice.metrics.token", "m".repeat(32));
    values.put("lattice.passkeys.rp-id", "login.example.com");
    values.put("lattice.passkeys.origins", List.of("https://login.example.com"));
    values.putAll(overrides);
    return ConfigFactory.parseMap(values).withFallback(ConfigFactory.load()).resolve();
  }

  @Test
  public void productionChecksAcceptValidProdConfig() {
    List<String> problems = ProductionChecks.problems(validProdConfig(Map.of()));
    assertEquals("expected no problems: " + problems, List.of(), problems);
  }

  @Test
  public void productionChecksRejectUnsafeDefaultsAndSharedSecrets() {
    List<String> devProblems = ProductionChecks.problems(ConfigFactory.load());
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("demo-users")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("session.secure")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("public-base-url")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("pairwise-secret")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("encryption-key")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("resource-servers")));
    assertTrue(devProblems.stream().anyMatch(p -> p.contains("cibasim.authlete.com")));

    List<String> sharedKeyProblems =
        ProductionChecks.problems(
            validProdConfig(
                Map.of(
                    "lattice.pairwise-secret",
                    "a".repeat(48),
                    "lattice.second-factor.encryption-key",
                    "a".repeat(48),
                    "lattice.ldap.enabled",
                    true,
                    "lattice.ldap.url",
                    "ldap://ldap.example.com:389",
                    "lattice.ldap.start-tls",
                    false,
                    "lattice.ciba.mode",
                    "async",
                    "lattice.ciba.base-url",
                    "https://auth-device.internal")));
    assertTrue(sharedKeyProblems.stream().anyMatch(p -> p.contains("pairwise-secret")));
    assertTrue(sharedKeyProblems.stream().anyMatch(p -> p.contains("encryption-key")));
    assertTrue(sharedKeyProblems.stream().anyMatch(p -> p.contains("cleartext ldap://")));
    assertTrue(sharedKeyProblems.stream().anyMatch(p -> p.contains("callback-secret")));
  }

  @Test
  public void cibaCallbackRequiresAsyncModeAndConfiguredSecret() {
    FakeAuthleteApi fake = new FakeAuthleteApi();
    Application syncApp = app(fake, Map.of("lattice.ciba.mode", "builtin"));
    Helpers.running(
        syncApp,
        () -> {
          Result r =
              route(
                  syncApp,
                  new Http.RequestBuilder()
                      .method("POST")
                      .uri("/api/backchannel/authentication/callback")
                      .bodyText("{\"request_id\":\"id\",\"result\":\"allow\"}")
                      .header("Content-Type", "application/json"));
          assertEquals(404, r.status());
        });

    Application asyncApp =
        app(
            fake,
            Map.of(
                "lattice.ciba.mode", "async", "lattice.ciba.callback-secret", "cb-secret-123456"));
    Helpers.running(
        asyncApp,
        () -> {
          Result missing =
              route(
                  asyncApp,
                  new Http.RequestBuilder()
                      .method("POST")
                      .uri("/api/backchannel/authentication/callback")
                      .bodyText("{\"request_id\":\"unknown\",\"result\":\"allow\"}")
                      .header("Content-Type", "application/json"));
          assertEquals(401, missing.status());

          Result authed =
              route(
                  asyncApp,
                  new Http.RequestBuilder()
                      .method("POST")
                      .uri("/api/backchannel/authentication/callback")
                      .header("Authorization", "Bearer cb-secret-123456")
                      .bodyText("{\"request_id\":\"unknown\",\"result\":\"allow\"}")
                      .header("Content-Type", "application/json"));
          assertEquals("authenticated reaches handler", 400, authed.status());
        });
  }

  @Test
  public void requiredActionsPasswordEndpointRefusesUsersWithoutPendingAction() {
    Application app = app(new FakeAuthleteApi());
    Helpers.running(
        app,
        () -> {
          Map<String, String> session =
              route(
                      app,
                      withCsrf(
                          post(
                              "/account/login",
                              Map.of("loginId", "john", "password", "john", "next", "account"))))
                  .session()
                  .data();
          Result r =
              route(
                  app,
                  withCsrf(
                          post(
                              "/account/actions/password",
                              Map.of(
                                  "password", "NewStrongPass!2026",
                                  "confirmation", "NewStrongPass!2026",
                                  "next", "account")))
                      .session(session));
          assertEquals(403, r.status());
        });
  }

  @Test
  public void hstsExemptsMetricsAndBlocksHostHeaderOpenRedirect() {
    Application app =
        app(
            new FakeAuthleteApi(),
            Map.of(
                "lattice.security.hsts.enabled",
                true,
                "lattice.metrics.enabled",
                true,
                "lattice.public-base-url",
                "https://login.example.com",
                "play.filters.hosts.allowed",
                List.of("login.example.com")));
    Helpers.running(
        app,
        () -> {
          Result metrics = route(app, get("/metrics").host("10.244.0.5:9000"));
          assertEquals("Prometheus scrapes /metrics over plain HTTP", 200, metrics.status());

          Result evilHost = route(app, get("/account").host("evil.example"));
          assertEquals(
              "AllowedHostsFilter runs before HstsFilter, blocking open redirect",
              400,
              evilHost.status());

          Result validRedirect = route(app, get("/account").host("login.example.com"));
          assertEquals(301, validRedirect.status());
          assertEquals(
              "https://login.example.com/account", validRedirect.redirectLocation().orElse(null));
        });
  }

  @Test
  public void discoveryIgnoresPatchUnlessTestEndpointsAreEnabled() {
    FakeAuthleteApi fake =
        new FakeAuthleteApi()
            .answer("getServiceConfiguration", args -> "{\"issuer\":\"https://as.example\"}");
    Application app = app(fake);
    Helpers.running(
        app,
        () -> {
          Result r =
              route(
                  app,
                  get(
                      "/.well-known/openid-configuration?patch=%5B%7B%22op%22%3A%22replace%22%7D%5D"));
          assertEquals(200, r.status());
          assertFalse(
              "patch request DTO was not forwarded",
              fake.lastRequest("getServiceConfiguration") instanceof ServiceConfigurationRequest);
        });
  }

  @Test
  public void dcrRejectsUnsafeRedirectUrisAndEnforcesObbCertOnUpdate() {
    FakeAuthleteApi fake =
        new FakeAuthleteApi()
            .answer(
                "getClient",
                args ->
                    new Client()
                        .setClientId(7L)
                        .setCustomMetadata("{\"software_roles\":[\"DADOS\"]}"));
    try (FakeObbDirectory directory = new FakeObbDirectory()) {
      Application app =
          app(
              fake,
              Map.of(
                  "lattice.obb.enabled",
                  true,
                  "lattice.obb.root-certificates",
                  List.of(ObbTestPki.rootFile()),
                  "lattice.obb.directory-jwks-uri",
                  directory.jwksUri,
                  "lattice.mtls.trust-proxy-headers",
                  true));
      Helpers.running(
          app,
          () -> {
            Result wildcard =
                route(
                    app,
                    new Http.RequestBuilder()
                        .method("POST")
                        .uri("/api/register")
                        .bodyText("{\"redirect_uris\":[\"https://app.example/*\"]}")
                        .header("Content-Type", "application/json"));
            assertEquals(400, wildcard.status());
            assertTrue(contentAsString(wildcard).contains("invalid_redirect_uri"));

            Result obbUpdateWithoutCert =
                route(
                    app,
                    new Http.RequestBuilder()
                        .method("PUT")
                        .uri("/api/register/7")
                        .header("Authorization", "Bearer rat-1")
                        .bodyText("{\"redirect_uris\":[\"https://client.example/cb\"]}")
                        .header("Content-Type", "application/json"));
            assertEquals(401, obbUpdateWithoutCert.status());
            assertEquals(0, fake.count("dynamicClientUpdate"));
          });
    }
  }

  @Test
  public void logoutRejectsIdTokenHintFromExternalTrustedIssuer() throws Exception {
    try (FakeUpstreamProvider external = new FakeUpstreamProvider()) {
      FakeAuthleteApi fake =
          new FakeAuthleteApi()
              .answer("getServiceConfiguration", args -> "{\"issuer\":\"https://lattice.example\"}")
              .answer("getServiceJwks", args -> "{\"keys\":[]}");
      Application app =
          app(
              fake,
              Map.of(
                  "lattice.trusted-jwt-issuers",
                  List.of(Map.of("issuer", external.issuer, "jwks-uri", external.jwksUri()))));
      Helpers.running(
          app,
          () -> {
            String externalJwt = external.jwt(external.issuer, "1001", "42");
            Result r = route(app, get("/api/logout?id_token_hint=" + externalJwt));
            assertEquals(400, r.status());
          });
    }
  }

  @Test
  public void credentialOfferUiCanBeDisabledAndRejectsJavascriptEndpoint() {
    Application disabled =
        app(new FakeAuthleteApi(), Map.of("lattice.vci.offer-ui.enabled", false));
    Helpers.running(
        disabled,
        () -> {
          assertEquals(404, route(disabled, get("/api/offer/issue")).status());
        });

    Application enabled = app(new FakeAuthleteApi());
    Helpers.running(
        enabled,
        () -> {
          Result r =
              route(
                  enabled,
                  withCsrf(
                      post(
                          "/api/offer/issue",
                          Map.of(
                              "loginId", "john",
                              "password", "john",
                              "credentialConfigurationIds", "[\"IdentityCredential\"]",
                              "credentialOfferEndpoint", "javascript:alert(1)"))));
          assertEquals(400, r.status());
        });
  }

  @Test
  public void authleteHealthBypassesResilienceCacheAndStaleFallback() {
    AtomicBoolean down = new AtomicBoolean(false);
    FakeAuthleteApi fake =
        new FakeAuthleteApi()
            .answer(
                "getServiceConfiguration",
                args -> {
                  if (down.get()) {
                    throw FakeAuthleteApi.failure(503);
                  }
                  return "{\"issuer\":\"https://lattice.example\"}";
                });
    ResilienceConfig rc =
        new ResilienceConfig(
            TestSettings.config(
                    Map.of(
                        "authlete.resilience.enabled", true,
                        "authlete.resilience.cache.ttl.service-configuration", "10m",
                        "authlete.resilience.cache.stale", "30m"))
                .getConfig("authlete.resilience"));
    AuthleteApi resilient = ResilientAuthleteApi.wrap(fake.api(), rc, (op, ev) -> {}).api();
    AuthleteHealth health = new AuthleteHealth(() -> resilient);

    // Warm the resilience cache first.
    resilient.getServiceConfiguration(false);
    assertEquals("UP", health.check().get("status"));

    // Simulate Authlete outage: regular resilient calls serve cached/stale, health reports DOWN.
    down.set(true);
    assertEquals("DOWN", health.check().get("status"));
  }

  @Test
  public void introspectionCacheNeverServesStaleTokensPastExpiry() throws Exception {
    AtomicBoolean down = new AtomicBoolean(false);
    long soonMillis = System.currentTimeMillis() + 120L;
    long soonSec = (System.currentTimeMillis() + 1_100L) / 1000L;
    FakeAuthleteApi fake =
        new FakeAuthleteApi()
            .answer(
                "introspection",
                args -> {
                  if (down.get()) {
                    throw FakeAuthleteApi.failure(503);
                  }
                  IntrospectionResponse r = new IntrospectionResponse();
                  r.setAction(IntrospectionResponse.Action.OK);
                  r.setExpiresAt(soonMillis);
                  return r;
                })
            .answer(
                "standardIntrospection",
                args -> {
                  if (down.get()) {
                    throw FakeAuthleteApi.failure(503);
                  }
                  StandardIntrospectionResponse r = new StandardIntrospectionResponse();
                  r.setAction(StandardIntrospectionResponse.Action.OK);
                  r.setResponseContent("{\"active\":true,\"exp\":" + soonSec + "}");
                  return r;
                });
    ResilienceConfig rc =
        new ResilienceConfig(
            TestSettings.config(
                    Map.of(
                        "authlete.resilience.enabled", true,
                        "authlete.resilience.retry.enabled", false,
                        "authlete.resilience.cache.ttl.introspection", "60s",
                        "authlete.resilience.cache.ttl.standard-introspection", "60s",
                        "authlete.resilience.cache.stale", "30m"))
                .getConfig("authlete.resilience"));
    AuthleteApi resilient = ResilientAuthleteApi.wrap(fake.api(), rc, (op, ev) -> {}).api();

    IntrospectionRequest req = new IntrospectionRequest().setToken("short-lived-token");
    assertEquals(IntrospectionResponse.Action.OK, resilient.introspection(req).getAction());

    down.set(true);
    Thread.sleep(200L);
    boolean threw = false;
    try {
      resilient.introspection(req);
    } catch (com.authlete.common.api.AuthleteApiException expected) {
      threw = true;
    }
    assertTrue("expired introspection must never be served stale", threw);

    // Also verify StandardIntrospectionResponse respects exp.
    down.set(false);
    StandardIntrospectionRequest sreq =
        new StandardIntrospectionRequest().setParameters("token=std-token");
    assertEquals(
        StandardIntrospectionResponse.Action.OK, resilient.standardIntrospection(sreq).getAction());
    down.set(true);
    Thread.sleep(1_300L);
    boolean stdThrew = false;
    try {
      resilient.standardIntrospection(sreq);
    } catch (com.authlete.common.api.AuthleteApiException expected) {
      stdThrew = true;
    }
    assertTrue("expired standard introspection must never be served stale", stdThrew);
  }
}
