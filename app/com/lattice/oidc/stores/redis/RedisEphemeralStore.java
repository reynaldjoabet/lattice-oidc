package com.lattice.oidc.stores.redis;

import com.lattice.oidc.common.JsonHelpers;
import com.lattice.oidc.stores.EphemeralStore;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import redis.clients.jedis.params.ScanParams;
import redis.clients.jedis.resps.ScanResult;

/**
 * {@link EphemeralStore} in Redis ({@code lattice.short-lived-state = redis}). Each entry is a key
 * that Redis expires on its own; single use is {@code GETDEL}, which only one caller can win.
 * Entries indexed by account are also listed in a sorted set per account, scored by expiry time.
 *
 * <p>Keys are {@code <prefix>eph:<namespace>:<key>}. Namespaces may contain ':' (for example
 * "interaction:authz"), so ':' and '%' in the key are escaped: the last ':' then always separates
 * the two, and no two (namespace, key) pairs share a Redis key. Keys without those characters,
 * which are nearly all of them, are stored as they are.
 *
 * <p>The per-account index may briefly hold keys that are gone or that now belong to another
 * account (a crash between two commands, or an entry replaced under another subject). Listing and
 * deleting by account therefore check each entry's own subject, and drop index members that no
 * longer match.
 */
@Singleton
public final class RedisEphemeralStore implements EphemeralStore {

  /** What is stored under an entry's key. */
  private record Stored(String owner, String subject, String json, Instant expiresAt) {}

  /**
   * Stores an entry and, when it has a subject, indexes it, in one atomic step. KEYS[1] is the
   * entry, KEYS[2] (optional) the subject's index. ARGV: value, ttl in ms, index member, expiry in
   * epoch ms. The index lives as long as its longest-lived entry.
   */
  private static final String PUT =
      "redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2]) "
          + "if #KEYS > 1 then "
          + "  redis.call('ZADD', KEYS[2], ARGV[4], ARGV[3]) "
          + "  if redis.call('PTTL', KEYS[2]) < tonumber(ARGV[2]) then "
          + "    redis.call('PEXPIRE', KEYS[2], ARGV[2]) "
          + "  end "
          + "end "
          + "return 1";

  private final RedisConnection redis;

  @Inject
  public RedisEphemeralStore(RedisConnection redis) {
    this.redis = redis;
  }

  /** {@code value} with '%' and ':' percent-encoded, so it can't contain the separator. */
  static String escape(String value) {
    return value.replace("%", "%25").replace(":", "%3A");
  }

  private String entryKey(String namespace, String key) {
    return redis.key("eph", namespace, escape(key));
  }

  private String subjectKey(String namespace, String subject) {
    return redis.key("eph-subject", namespace, escape(subject));
  }

  private static Entry entry(String namespace, String key, String value) {
    Stored stored = JsonHelpers.read(value, Stored.class);
    return new Entry(
        namespace, key, stored.owner(), stored.subject(), stored.json(), stored.expiresAt());
  }

  @Override
  public void put(
      String namespace, String key, String owner, String subject, String json, Duration ttl) {
    long millis = Math.max(1, ttl.toMillis());
    Instant expiresAt = Instant.now().plusMillis(millis);
    String value = JsonHelpers.write(new Stored(owner, subject, json, expiresAt));
    List<String> keys =
        subject == null
            ? List.of(entryKey(namespace, key))
            : List.of(entryKey(namespace, key), subjectKey(namespace, subject));
    redis
        .client()
        .eval(
            PUT,
            keys,
            List.of(value, String.valueOf(millis), key, String.valueOf(expiresAt.toEpochMilli())));
  }

  @Override
  public Optional<Entry> get(String namespace, String key) {
    if (key == null) {
      return Optional.empty();
    }
    return Optional.ofNullable(redis.client().get(entryKey(namespace, key)))
        .map(value -> entry(namespace, key, value));
  }

  @Override
  public Optional<Entry> take(String namespace, String key) {
    if (key == null) {
      return Optional.empty();
    }
    Optional<Entry> taken =
        Optional.ofNullable(redis.client().getDel(entryKey(namespace, key)))
            .map(value -> entry(namespace, key, value));
    taken
        .filter(entry -> entry.subject() != null)
        .ifPresent(entry -> redis.client().zrem(subjectKey(namespace, entry.subject()), key));
    return taken;
  }

  /** Soonest to expire first. */
  @Override
  public List<Entry> bySubject(String namespace, String subject) {
    String index = subjectKey(namespace, subject);
    long now = Instant.now().toEpochMilli();
    redis.client().zremrangeByScore(index, Double.NEGATIVE_INFINITY, now);
    List<String> keys = redis.client().zrange(index, 0, -1);
    if (keys.isEmpty()) {
      return List.of();
    }
    List<String> values =
        redis
            .client()
            .mget(keys.stream().map(key -> entryKey(namespace, key)).toArray(String[]::new));
    List<Entry> entries = new ArrayList<>();
    List<String> stale = new ArrayList<>();
    for (int i = 0; i < keys.size(); i++) {
      Entry entry = values.get(i) == null ? null : entry(namespace, keys.get(i), values.get(i));
      if (entry != null && subject.equals(entry.subject())) {
        entries.add(entry);
      } else {
        stale.add(keys.get(i)); // gone, or replaced under another subject
      }
    }
    if (!stale.isEmpty()) {
      redis.client().zrem(index, stale.toArray(String[]::new));
    }
    return entries;
  }

  @Override
  public void delete(String namespace, String key) {
    take(namespace, key);
  }

  /**
   * Deletes what {@link #bySubject} lists, and removes exactly those keys from the index: an entry
   * the account gets meanwhile stays listed, so a later sign-out everywhere still finds it.
   */
  @Override
  public int deleteBySubject(String namespace, String subject) {
    List<Entry> entries = bySubject(namespace, subject);
    if (entries.isEmpty()) {
      return 0;
    }
    redis
        .client()
        .del(
            entries.stream().map(entry -> entryKey(namespace, entry.key())).toArray(String[]::new));
    redis
        .client()
        .zrem(
            subjectKey(namespace, subject),
            entries.stream().map(Entry::key).toArray(String[]::new));
    return entries.size();
  }

  @Override
  public long count(String namespace) {
    return counts().getOrDefault(namespace, 0L);
  }

  /** Scans every entry key: fine for the operator console, not for request paths. */
  @Override
  public Map<String, Long> counts() {
    Map<String, Long> counts = new TreeMap<>();
    java.util.Set<String> seen = new java.util.HashSet<>();
    String prefix = redis.key("eph") + ":";
    ScanParams params = new ScanParams().match(RedisCounterStore.glob(prefix) + "*").count(1_000);
    String cursor = ScanParams.SCAN_POINTER_START;
    do {
      ScanResult<String> page = redis.client().scan(cursor, params);
      for (String key : page.getResult()) {
        if (!seen.add(key)) {
          continue; // Redis SCAN can return duplicates during rehashing.
        }
        String rest = key.substring(prefix.length());
        // Keys are escaped, so the last ':' ends the namespace.
        int end = rest.lastIndexOf(':');
        counts.merge(end > 0 ? rest.substring(0, end) : rest, 1L, Long::sum);
      }
      cursor = page.getCursor();
    } while (!cursor.equals(ScanParams.SCAN_POINTER_START));
    return counts;
  }
}
