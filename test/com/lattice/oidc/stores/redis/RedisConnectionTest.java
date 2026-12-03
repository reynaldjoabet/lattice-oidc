package com.lattice.oidc.stores.redis;

import static com.lattice.oidc.OidcTestSupport.app;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.lattice.oidc.cache.ReadCache;
import com.lattice.oidc.client.FakeAuthleteApi;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.After;
import org.junit.Test;
import play.Application;
import play.test.Helpers;
import redis.clients.jedis.Connection;
import redis.clients.jedis.exceptions.JedisException;

/** The Redis connection's limits, and the read cache it serves ({@code lattice.cache = redis}). */
public class RedisConnectionTest {

  private Application app;

  private RedisConnection start(Map<String, Object> extra) {
    Map<String, Object> settings = new HashMap<>(TestRedis.settings());
    settings.putAll(extra);
    app = app(new FakeAuthleteApi(), settings);
    Helpers.start(app);
    return app.injector().instanceOf(RedisConnection.class);
  }

  @After
  public void stop() {
    if (app != null) {
      Helpers.stop(app);
    }
  }

  @Test
  public void aBusyPoolFailsAfterPoolWaitInsteadOfBlockingForever() {
    RedisConnection redis =
        start(Map.of("lattice.redis.pool-size", 1, "lattice.redis.pool-wait", "200 ms"));
    try (Connection held = redis.client().getPool().getResource()) {
      long started = System.nanoTime();
      assertThrows(JedisException.class, () -> redis.client().get(redis.key("anything")));
      Duration waited = Duration.ofNanos(System.nanoTime() - started);
      assertTrue("gave up after about pool-wait: " + waited, waited.toMillis() < 2_000);
    }
    assertEquals(
        "and works again once a connection is free", null, redis.client().get(redis.key("x")));
  }

  @Test
  public void thePoolSizeIsTheConfiguredOne() {
    RedisConnection redis = start(Map.of("lattice.redis.pool-size", 5));
    assertEquals(5, redis.client().getPool().getMaxTotal());
  }

  @Test
  public void theReadCacheStoresInvalidatesAndKeepsRegionsApart() {
    start(Map.of());
    ReadCache cache = app.injector().instanceOf(ReadCache.class);
    cache.put("users", "1001", "{\"name\":\"Jane\"}");
    cache.put("sessions", "1001", "{\"id\":\"s\"}");
    assertEquals(Optional.of("{\"name\":\"Jane\"}"), cache.get("users", "1001"));
    assertEquals(Optional.of("{\"id\":\"s\"}"), cache.get("sessions", "1001"));
    cache.invalidate("users", "1001");
    assertEquals(Optional.empty(), cache.get("users", "1001"));
    assertEquals(Optional.of("{\"id\":\"s\"}"), cache.get("sessions", "1001"));
  }

  @Test
  public void anInvalidUrlStopsTheServerAtStartup() {
    RuntimeException e =
        assertThrows(
            RuntimeException.class,
            () -> start(Map.of("lattice.redis.url", "http://localhost:6379")));
    Throwable cause = e;
    while (cause.getCause() != null && !(cause instanceof IllegalArgumentException)) {
      cause = cause.getCause();
    }
    assertTrue(
        String.valueOf(cause.getMessage()), cause.getMessage().contains("lattice.redis.url"));
  }
}
