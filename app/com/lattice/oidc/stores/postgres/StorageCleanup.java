package com.lattice.oidc.stores.postgres;

import com.lattice.oidc.client.AuthleteExecutionContext;
import com.lattice.oidc.common.LatticeConfig;
import com.lattice.oidc.metrics.Metrics;
import com.typesafe.config.Config;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;
import org.apache.pekko.actor.ActorSystem;
import org.apache.pekko.actor.Cancellable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import play.inject.ApplicationLifecycle;

/**
 * Deletes expired rows every {@code lattice.postgres.cleanup-interval}: short-lived entries,
 * counters, consents past their keep date, audit events past {@code lattice.audit.retention}, and
 * sessions past their lifetime or idle for longer than {@code lattice.session.idle-timeout}. Every
 * server runs it; the deletes are idempotent, so running it on several servers at once is harmless.
 * Lookups already ignore expired rows, so the cleanup only reclaims space.
 */
@Singleton
public final class StorageCleanup {

  private static final Logger LOG = LoggerFactory.getLogger(StorageCleanup.class);

  private final PostgresDatabase database;
  private final LatticeConfig config;
  private final Duration auditRetention;
  private final Metrics metrics;
  private final AtomicBoolean running = new AtomicBoolean();
  private final ReentrantLock runLock = new ReentrantLock();
  private volatile boolean stopped;

  @Inject
  public StorageCleanup(
      PostgresDatabase database,
      LatticeConfig config,
      Config rawConfig,
      ActorSystem actorSystem,
      AuthleteExecutionContext executionContext,
      ApplicationLifecycle lifecycle,
      Metrics metrics) {
    this.database = database;
    this.metrics = metrics;
    this.config = config;
    this.auditRetention = rawConfig.getDuration("lattice.audit.retention");
    Duration interval = rawConfig.getDuration("lattice.postgres.cleanup-interval");
    Cancellable task =
        actorSystem
            .scheduler()
            .scheduleAtFixedRate(interval, interval, this::run, executionContext);
    lifecycle.addStopHook(
        () ->
            CompletableFuture.runAsync(
                () -> {
                  stopped = true;
                  task.cancel();
                  // Wait for any in-flight batch to finish before PostgresDatabase closes HikariCP.
                  runLock.lock();
                  runLock.unlock();
                }));
  }

  /** Rows deleted per statement, so a backlog never becomes one long DELETE holding many locks. */
  static final int BATCH = 1_000;

  /** Batches per table and run; what is left waits for the next run. */
  static final int MAX_BATCHES = 100;

  void run() {
    if (stopped || !running.compareAndSet(false, true)) {
      return;
    }
    runLock.lock();
    try {
      if (stopped) {
        return;
      }
      long entries = deleteInBatches("ephemeral", "expires_at <= now()");
      long counters = deleteInBatches("counters", "window_ends_at <= now()");
      long consents = deleteInBatches("obb_consents", "keep_until <= now()");
      long auditEvents =
          deleteInBatches(
              "audit_events", "occurred_at <= now() - make_interval(secs => ?)", auditRetention);
      long sessions = deleteSessions();
      metrics.storageCleanup("ephemeral", entries);
      metrics.storageCleanup("counters", counters);
      metrics.storageCleanup("obb_consents", consents);
      metrics.storageCleanup("audit_events", auditEvents);
      metrics.storageCleanup("sessions", sessions);
      if (entries + counters + consents + sessions > 0) {
        LOG.debug(
            "Storage cleanup: {} entries, {} counters, {} consents, {} sessions",
            entries,
            counters,
            consents,
            sessions);
      }
    } catch (RuntimeException e) {
      metrics.storageCleanupFailure();
      LOG.warn("Storage cleanup failed: {}", e.getMessage());
    } finally {
      runLock.unlock();
      running.set(false);
    }
  }

  /**
   * Sessions past their lifetime, or idle for longer than their idle limit ("keep me signed in"
   * sessions have their own; zero means no idle limit). Candidates for idleness come from the index
   * on last_seen_bucket, which is never later than the exact last_seen_at; the exact time decides.
   */
  private long deleteSessions() {
    Duration idle = config.sessionIdleTimeout();
    Duration rememberedIdle = config.rememberMe().idleTimeout();
    Duration shortest =
        Stream.of(idle, rememberedIdle)
            .filter(limit -> !limit.isZero())
            .min(Duration::compareTo)
            .orElse(null);
    if (shortest == null) {
      return deleteInBatches("sessions", "expires_at <= now()");
    }
    return deleteInBatches(
        "sessions",
        """
        expires_at <= now()
          OR (last_seen_bucket <= now() - make_interval(secs => ?)
              AND ((NOT remember_me AND ? > 0 AND last_seen_at <= now() - make_interval(secs => ?))
                OR (remember_me AND ? > 0 AND last_seen_at <= now() - make_interval(secs => ?))))
        """,
        shortest,
        idle,
        idle,
        rememberedIdle,
        rememberedIdle);
  }

  /**
   * Deletes the rows matching {@code condition}, {@link #BATCH} per statement, each statement in a
   * transaction of its own. {@code FOR UPDATE SKIP LOCKED}: when several servers clean up at once,
   * each takes rows the others don't hold, instead of waiting for them.
   */
  private long deleteInBatches(String table, String condition, Object... parameters) {
    String sql =
        "DELETE FROM %s WHERE ctid = ANY (ARRAY (SELECT ctid FROM %s WHERE %s LIMIT %d FOR UPDATE SKIP LOCKED))"
            .formatted(table, table, condition, BATCH);
    long deleted = 0;
    for (int batch = 0; batch < MAX_BATCHES && !stopped; batch++) {
      int rows = database.update(sql, parameters);
      deleted += rows;
      if (rows < BATCH) {
        break;
      }
    }
    return deleted;
  }
}
