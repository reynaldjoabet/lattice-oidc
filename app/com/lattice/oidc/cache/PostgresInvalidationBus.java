package com.lattice.oidc.cache;

import com.lattice.oidc.metrics.Metrics;
import com.lattice.oidc.stores.postgres.PostgresDatabase;
import com.typesafe.config.Config;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.BiConsumer;
import org.postgresql.PGConnection;
import org.postgresql.PGNotification;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import play.inject.ApplicationLifecycle;

/**
 * {@link InvalidationBus} over PostgreSQL {@code LISTEN}/{@code NOTIFY}: every server listens on
 * one channel on a dedicated connection. A periodic {@code SELECT 1} heartbeat detects half-open
 * TCP drops quickly; on disconnect and reconnect each server clears its local cache so missed
 * announcements never leave stale entries behind.
 */
@Singleton
public final class PostgresInvalidationBus implements InvalidationBus {

  private static final Logger LOG = LoggerFactory.getLogger(PostgresInvalidationBus.class);
  static final String CHANNEL = "lattice_cache_invalidation";
  private static final long HEARTBEAT_INTERVAL_MS = 30_000L;
  private static final long INITIAL_BACKOFF_MS = 1_000L;
  private static final long MAX_BACKOFF_MS = 30_000L;

  private final PostgresDatabase database;
  private final Config postgres;
  private final Metrics metrics;
  private final List<BiConsumer<String, String>> listeners = new CopyOnWriteArrayList<>();
  private volatile boolean running = true;
  private volatile Connection activeConnection;

  @Inject
  public PostgresInvalidationBus(
      PostgresDatabase database, Config config, ApplicationLifecycle lifecycle, Metrics metrics) {
    this.database = database;
    this.metrics = metrics;
    this.postgres = config.getConfig("lattice.postgres");
    Thread listener = Thread.ofVirtual().name("lattice-cache-invalidation").start(this::listen);
    lifecycle.addStopHook(
        () ->
            CompletableFuture.runAsync(
                () -> {
                  running = false;
                  closeQuietly(activeConnection);
                  listener.interrupt();
                  try {
                    listener.join(3_000L);
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
  }

  @Override
  public void publish(String region, String key) {
    database.query("SELECT pg_notify(?, ?)", row -> null, CHANNEL, region + "|" + key);
  }

  @Override
  public void subscribe(BiConsumer<String, String> listener) {
    listeners.add(listener);
  }

  private Connection openConnection() throws SQLException {
    Properties props = new Properties();
    props.setProperty("user", postgres.getString("username"));
    props.setProperty("password", postgres.getString("password"));
    props.setProperty("connectTimeout", "5");
    props.setProperty("socketTimeout", "15");
    props.setProperty("tcpKeepAlive", "true");
    return DriverManager.getConnection(postgres.getString("url"), props);
  }

  private void listen() {
    boolean reconnecting = false;
    long backoffMs = INITIAL_BACKOFF_MS;
    while (running) {
      try (Connection connection = openConnection()) {
        activeConnection = connection;
        try (Statement statement = connection.createStatement()) {
          statement.execute("LISTEN " + CHANNEL);
        }
        backoffMs = INITIAL_BACKOFF_MS;
        if (reconnecting) {
          // Announcements made while disconnected were missed: start from an empty cache.
          deliver(null, null);
          metrics.invalidationListenerReconnect();
          LOG.info("Cache invalidation listener reconnected; cache cleared");
        }
        PGConnection notifications = connection.unwrap(PGConnection.class);
        long lastHeartbeat = System.currentTimeMillis();
        while (running) {
          PGNotification[] received = notifications.getNotifications(1_000);
          if (received != null) {
            for (PGNotification notification : received) {
              String payload = notification.getParameter();
              int separator = payload.indexOf('|');
              if (separator > 0) {
                deliver(payload.substring(0, separator), payload.substring(separator + 1));
              }
            }
          }
          long now = System.currentTimeMillis();
          if (now - lastHeartbeat >= HEARTBEAT_INTERVAL_MS) {
            // Detects half-open TCP drops / silent failovers within HEARTBEAT_INTERVAL_MS.
            try (Statement ping = connection.createStatement()) {
              ping.execute("SELECT 1");
            }
            lastHeartbeat = now;
          }
        }
      } catch (Exception e) {
        if (!running) {
          return;
        }
        LOG.warn("Cache invalidation listener disconnected: {}", e.getMessage());
        // Clear local cache immediately so stale data isn't served while disconnected.
        deliver(null, null);
        reconnecting = true;
        long jitter = ThreadLocalRandom.current().nextLong(0, Math.max(1L, backoffMs / 4));
        try {
          Thread.sleep(backoffMs + jitter);
        } catch (InterruptedException interrupted) {
          return;
        }
        backoffMs = Math.min(MAX_BACKOFF_MS, backoffMs * 2);
      } finally {
        activeConnection = null;
      }
    }
  }

  private void deliver(String region, String key) {
    for (BiConsumer<String, String> listener : listeners) {
      try {
        listener.accept(region, key);
      } catch (RuntimeException e) {
        LOG.warn("Cache invalidation listener callback failed: {}", e.getMessage());
      }
    }
  }

  private static void closeQuietly(Connection connection) {
    if (connection != null) {
      try {
        connection.close();
      } catch (SQLException ignored) {
        // Shutting down.
      }
    }
  }
}
