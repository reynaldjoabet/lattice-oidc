package com.lattice.oidc.cache;

import com.lattice.oidc.stores.redis.RedisConnection;
import com.typesafe.config.Config;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Duration;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import redis.clients.jedis.params.SetParams;

/**
 * {@code lattice.cache = redis}: one cache shared by every server, so invalidating it is simply
 * deleting the entry. Entries expire after {@code lattice.cache.ttl}.
 *
 * <p>Errors fail open: a Redis blip or timeout falls back to the backing store instead of taking
 * down sign-ins and session lookups while PostgreSQL is healthy.
 */
@Singleton
public final class RedisReadCache implements ReadCache {

  private static final Logger LOG = LoggerFactory.getLogger(RedisReadCache.class);

  private final RedisConnection redis;
  private final Duration ttl;

  @Inject
  public RedisReadCache(RedisConnection redis, Config config) {
    this.redis = redis;
    this.ttl = config.getDuration("lattice.cache.ttl");
  }

  @Override
  public Optional<String> get(String region, String key) {
    try {
      return Optional.ofNullable(redis.client().get(redis.key("cache", region, key)));
    } catch (RuntimeException e) {
      LOG.warn(
          "Redis read cache get failed for {}:{}; falling back to backing store: {}",
          region,
          key,
          e.getMessage());
      return Optional.empty();
    }
  }

  @Override
  public void put(String region, String key, String json) {
    long ttlMillis = ttl.toMillis();
    if (ttlMillis <= 0) {
      return;
    }
    try {
      redis
          .client()
          .set(redis.key("cache", region, key), json, SetParams.setParams().px(ttlMillis));
    } catch (RuntimeException e) {
      LOG.warn("Redis read cache put failed for {}:{}: {}", region, key, e.getMessage());
    }
  }

  @Override
  public void invalidate(String region, String key) {
    try {
      redis.client().del(redis.key("cache", region, key));
    } catch (RuntimeException e) {
      LOG.warn("Redis read cache invalidate failed for {}:{}: {}", region, key, e.getMessage());
    }
  }
}
