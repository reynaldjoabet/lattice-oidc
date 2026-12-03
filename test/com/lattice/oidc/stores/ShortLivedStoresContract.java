package com.lattice.oidc.stores;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.lattice.oidc.common.JsonHelpers;
import com.lattice.oidc.stores.EphemeralStore.Entry;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.Test;

/**
 * What every {@link EphemeralStore} and {@link CounterStore} must do, whichever holds the state:
 * memory, PostgreSQL or Redis. Each implementation's test extends this class and supplies its
 * stores. Tests use their own namespaces and keys, so they can share one store.
 */
public abstract class ShortLivedStoresContract {

  protected abstract EphemeralStore entries();

  protected abstract CounterStore counters();

  protected static final Duration LONG = Duration.ofMinutes(5);

  protected static String unique(String prefix) {
    return prefix + "-" + UUID.randomUUID();
  }

  /** Runs {@code task} on {@code threads} threads at once and returns their results. */
  private static <T> List<T> concurrently(int threads, Callable<T> task) throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    try {
      List<Future<T>> futures = new ArrayList<>();
      for (int i = 0; i < threads; i++) {
        futures.add(pool.submit(task));
      }
      List<T> results = new ArrayList<>();
      for (Future<T> future : futures) {
        results.add(future.get());
      }
      return results;
    } finally {
      pool.shutdownNow();
    }
  }

  // ------------------------------------------------------------------------------ entries

  @Test
  public void anEntryReadsBackAndIsReplacedByTheSameKey() {
    String ns = unique("ns");
    entries().put(ns, "k", "owner-1", "sub-1", "{\"a\":1}", LONG);
    Entry entry = entries().get(ns, "k").orElseThrow();
    assertEquals("owner-1", entry.owner());
    assertEquals("sub-1", entry.subject());
    assertEquals(Map.of("a", 1), JsonHelpers.readMap(entry.json()));

    entries().put(ns, "k", "owner-2", null, "{\"b\":2}", LONG);
    Entry replaced = entries().get(ns, "k").orElseThrow();
    assertEquals("owner-2", replaced.owner());
    assertEquals(null, replaced.subject());
    assertEquals(Map.of("b", 2), JsonHelpers.readMap(replaced.json()));
  }

  @Test
  public void anExpiredEntryIsNotFound() throws Exception {
    String ns = unique("ns");
    entries().put(ns, "k", null, null, "{}", Duration.ofMillis(50));
    Thread.sleep(150);
    assertEquals(Optional.empty(), entries().get(ns, "k"));
    assertEquals(Optional.empty(), entries().take(ns, "k"));
    assertEquals(0, entries().count(ns));
  }

  @Test
  public void anEntryCanBeTakenOnlyOnceEvenConcurrently() throws Exception {
    String ns = unique("ns");
    entries().put(ns, "code", null, null, "{}", LONG);
    List<Optional<Entry>> taken = concurrently(8, () -> entries().take(ns, "code"));
    assertEquals(
        "exactly one caller receives the entry",
        1,
        taken.stream().filter(Optional::isPresent).count());
    assertEquals(Optional.empty(), entries().get(ns, "code"));
  }

  @Test
  public void entriesAreListedSoonestToExpireFirstAndDeletedBySubject() {
    String ns = unique("ns");
    entries().put(ns, "later", null, "alice", "{}", Duration.ofMinutes(9));
    entries().put(ns, "sooner", null, "alice", "{}", Duration.ofMinutes(3));
    entries().put(ns, "bob", null, "bob", "{}", LONG);
    assertEquals(
        List.of("sooner", "later"),
        entries().bySubject(ns, "alice").stream().map(Entry::key).toList());
    assertEquals(2, entries().deleteBySubject(ns, "alice"));
    assertEquals(List.of(), entries().bySubject(ns, "alice"));
    assertEquals(1, entries().count(ns));
  }

  @Test
  public void anEntryCanBeDeleted() {
    String ns = unique("ns");
    entries().put(ns, "k", null, null, "{}", LONG);
    entries().delete(ns, "k");
    assertEquals(Optional.empty(), entries().get(ns, "k"));
  }

  @Test
  public void liveEntriesAreCountedPerNamespace() {
    String a = unique("a");
    String b = unique("b");
    entries().put(a, "1", null, null, "{}", LONG);
    entries().put(a, "2", null, null, "{}", LONG);
    entries().put(b, "1", null, null, "{}", LONG);
    Map<String, Long> counts = entries().counts();
    assertEquals(Long.valueOf(2), counts.get(a));
    assertEquals(Long.valueOf(1), counts.get(b));
  }

  @Test
  public void namespacesAndKeysWithColonsNeverCollide() {
    // Namespaces contain ':' ("interaction:authz"), and so can keys (a subject inside a key).
    String base = unique("interaction");
    entries().put(base + ":authz", "code", null, null, "{\"from\":\"namespace\"}", LONG);
    entries().put(base, "authz:code", null, null, "{\"from\":\"key\"}", LONG);
    assertEquals(
        Map.of("from", "namespace"),
        JsonHelpers.readMap(entries().get(base + ":authz", "code").orElseThrow().json()));
    assertEquals(
        Map.of("from", "key"),
        JsonHelpers.readMap(entries().get(base, "authz:code").orElseThrow().json()));
    Map<String, Long> counts = entries().counts();
    assertEquals(Long.valueOf(1), counts.get(base + ":authz"));
    assertEquals(Long.valueOf(1), counts.get(base));
  }

  @Test
  public void keysAndSubjectsWithPercentAndColonsReadBackUnchanged() {
    String ns = unique("ns");
    String key = "google:12345|50%:x";
    String subject = "upstream:user%3A1";
    entries().put(ns, key, null, subject, "{}", LONG);
    assertEquals(key, entries().get(ns, key).orElseThrow().key());
    assertEquals(List.of(key), entries().bySubject(ns, subject).stream().map(Entry::key).toList());
    assertEquals(List.of(), entries().bySubject(ns, "upstream:user:1"));
  }

  @Test
  public void anEntryReplacedUnderAnotherSubjectMovesToIt() {
    String ns = unique("ns");
    entries().put(ns, "k", null, "alice", "{}", LONG);
    entries().put(ns, "k", null, "bob", "{}", LONG);
    assertEquals(List.of(), entries().bySubject(ns, "alice"));
    assertEquals(List.of("k"), entries().bySubject(ns, "bob").stream().map(Entry::key).toList());
    assertEquals(
        "alice's sign-out doesn't delete bob's entry", 0, entries().deleteBySubject(ns, "alice"));
    assertTrue(entries().get(ns, "k").isPresent());
  }

  @Test
  public void aTakenEntryLeavesItsSubjectsList() {
    String ns = unique("ns");
    entries().put(ns, "k", null, "alice", "{}", LONG);
    entries().take(ns, "k");
    assertEquals(List.of(), entries().bySubject(ns, "alice"));
    assertEquals(0, entries().deleteBySubject(ns, "alice"));
  }

  @Test
  public void deletingBySubjectLeavesOtherNamespacesAlone() {
    String a = unique("a");
    String b = unique("b");
    entries().put(a, "k", null, "alice", "{}", LONG);
    entries().put(b, "k", null, "alice", "{}", LONG);
    assertEquals(1, entries().deleteBySubject(a, "alice"));
    assertTrue(entries().get(b, "k").isPresent());
  }

  // ----------------------------------------------------------------------------- counters

  @Test
  public void aCounterCountsWithinItsWindow() {
    String key = unique("login");
    assertEquals(1, counters().increment(key, LONG));
    assertEquals(2, counters().increment(key, LONG));
    assertEquals(3, counters().increment(key, LONG));
    assertEquals(3, counters().count(key));
  }

  @Test
  public void anEndedWindowStartsOver() throws Exception {
    String key = unique("login");
    counters().increment(key, Duration.ofMillis(50));
    counters().increment(key, Duration.ofMillis(50));
    Thread.sleep(150);
    assertEquals("an ended window doesn't count", 0, counters().count(key));
    assertEquals("and the next increment starts at 1", 1, counters().increment(key, LONG));
  }

  @Test
  public void concurrentIncrementsAllCount() throws Exception {
    String key = unique("spray");
    List<Long> results = concurrently(20, () -> counters().increment(key, LONG));
    assertEquals(20, counters().count(key));
    assertEquals("each caller saw a distinct count", 20, results.stream().distinct().count());
  }

  @Test
  public void countersAreResetOneByOneOrByPrefix() {
    String prefix = unique("p") + ":";
    counters().increment(prefix + "a", LONG);
    counters().increment(prefix + "b", LONG);
    counters().increment(prefix + "b", LONG);
    counters().reset(prefix + "a");
    assertEquals(0, counters().count(prefix + "a"));
    assertEquals(2, counters().count(prefix + "b"));
    counters().resetPrefix(prefix);
    assertEquals(0, counters().count(prefix + "b"));
  }

  @Test
  public void countersAtOrAboveAMinimumAreCountedByPrefix() {
    String prefix = unique("p") + ":";
    counters().increment(prefix + "one", LONG);
    for (int i = 0; i < 3; i++) {
      counters().increment(prefix + "three", LONG);
    }
    for (int i = 0; i < 5; i++) {
      counters().increment(prefix + "five", LONG);
    }
    assertEquals(2, counters().countAtLeast(prefix, 3));
    assertEquals(3, counters().countAtLeast(prefix, 1));
    assertEquals(0, counters().countAtLeast(prefix, 6));
  }

  @Test
  public void aPrefixIsMatchedLiterallyEvenWithGlobCharacters() {
    // A prefix such as an email or IP address may contain characters that are patterns elsewhere.
    String base = unique("p");
    counters().increment(base + "*[x]:a", LONG);
    counters().increment(base + "Zx:a", LONG);
    counters().resetPrefix(base + "*[x]");
    assertEquals(0, counters().count(base + "*[x]:a"));
    assertEquals("a key the pattern would match isn't touched", 1, counters().count(base + "Zx:a"));
    assertEquals(1, counters().countAtLeast(base, 1));
  }
}
