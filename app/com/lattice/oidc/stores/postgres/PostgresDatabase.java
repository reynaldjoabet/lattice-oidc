package com.lattice.oidc.stores.postgres;

import com.lattice.oidc.metrics.Metrics;
import com.typesafe.config.Config;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import play.inject.ApplicationLifecycle;

/**
 * The PostgreSQL connection pool ({@code lattice.postgres}) and the schema migrations in {@code
 * conf/db/migration} (Flyway).
 *
 * <p>{@code lattice.postgres.migrations} decides who migrates. {@code check} (production): the
 * deployment has run {@link MigrateDatabase} before this version starts, and the server only
 * refuses to start if a migration it needs is missing or failed. A database newer than this version
 * is accepted, so rolling back to the previous release still starts. {@code apply} (development and
 * tests): the server migrates the database itself at startup.
 *
 * <p>Every pooled connection has a {@code statement_timeout}, a {@code lock_timeout} and an {@code
 * idle_in_transaction_session_timeout}, so a slow query, a long lock wait or a transaction left
 * open can't hold a connection, or the locks it took, indefinitely.
 *
 * <p>The helpers run one statement each on a pooled connection with auto-commit; every store
 * operation that must be atomic is a single statement. {@link Instant} parameters are sent as
 * {@code timestamptz} and {@link Duration} parameters as seconds.
 */
@Singleton
public final class PostgresDatabase {

  private static final Logger LOG = LoggerFactory.getLogger(PostgresDatabase.class);

  /** Maps the current row of a result. */
  @FunctionalInterface
  public interface Row<T> {
    T map(ResultSet row) throws SQLException;
  }

  private final HikariDataSource dataSource;

  @Inject
  public PostgresDatabase(Config config, ApplicationLifecycle lifecycle, Metrics metrics) {
    Config postgres = config.getConfig("lattice.postgres");
    HikariConfig hikari = new HikariConfig();
    hikari.setPoolName("lattice-postgres");
    hikari.setJdbcUrl(postgres.getString("url"));
    hikari.setUsername(postgres.getString("username"));
    hikari.setPassword(postgres.getString("password"));
    hikari.setMaximumPoolSize(postgres.getInt("maximum-pool-size"));
    int statementTimeoutMs = millis(postgres, "statement-timeout");
    // Client-side socket timeout (seconds) slightly above server-side statement_timeout, plus TCP
    // keepalive, so a silent network partition or failover cannot hang a pooled connection forever.
    int socketTimeoutSeconds = Math.max(5, (statementTimeoutMs + 999) / 1000 + 5);
    hikari.addDataSourceProperty("connectTimeout", "5");
    hikari.addDataSourceProperty("socketTimeout", Integer.toString(socketTimeoutSeconds));
    hikari.addDataSourceProperty("tcpKeepAlive", "true");
    hikari.addDataSourceProperty(
        "options",
        "-c statement_timeout=%d -c lock_timeout=%d -c idle_in_transaction_session_timeout=%d"
            .formatted(
                statementTimeoutMs,
                millis(postgres, "lock-timeout"),
                millis(postgres, "idle-in-transaction-timeout")));
    hikari.setMetricRegistry(metrics.registry());
    this.dataSource = new HikariDataSource(hikari);
    lifecycle.addStopHook(
        () -> {
          dataSource.close();
          return CompletableFuture.completedFuture(null);
        });
    Flyway flyway = flyway(Flyway.configure().dataSource(dataSource));
    String migrations = postgres.getString("migrations");
    switch (migrations) {
      case "apply" -> {
        var result = flyway.migrate();
        LOG.info(
            "PostgreSQL storage ready (schema migrated to version {})", result.targetSchemaVersion);
      }
      case "check" -> {
        check(flyway);
        LOG.info(
            "PostgreSQL storage ready (schema version {}, migrated by the deployment)",
            flyway.info().current() == null ? "none" : flyway.info().current().getVersion());
      }
      default ->
          throw new IllegalArgumentException(
              "lattice.postgres.migrations must be \"apply\" or \"check\", not \""
                  + migrations
                  + "\"");
    }
  }

  /**
   * Flyway for Lattice's migrations. Each migration waits at most 5 seconds for a lock: an {@code
   * ALTER TABLE} queued behind a long query would otherwise make every later query on that table
   * wait behind it. A migration that fails on the timeout can simply be run again.
   */
  static Flyway flyway(FluentConfiguration configuration) {
    return configuration
        .locations("classpath:db/migration")
        .initSql("SET lock_timeout = '5s'")
        // A database migrated by a newer release (after a rollback) has migrations this version
        // doesn't know: that's expected, not an error.
        .ignoreMigrationPatterns("*:future")
        // Flyway's lock as a session advisory lock, not one held in an open transaction:
        // CREATE INDEX CONCURRENTLY waits for every open transaction, including that one, and
        // would otherwise never finish (with lock_timeout, it fails after 5 seconds).
        .configuration(Map.of("flyway.postgresql.transactional.lock", "false"))
        .load();
  }

  /** Refuses to start unless every migration this version needs has been applied successfully. */
  static void check(Flyway flyway) {
    MigrationInfo[] pending = flyway.info().pending();
    List<String> problems = new ArrayList<>();
    for (MigrationInfo migration : flyway.info().all()) {
      if (migration.getState().isFailed()) {
        problems.add("V" + migration.getVersion() + " (" + migration.getDescription() + ") failed");
      }
    }
    for (MigrationInfo migration : pending) {
      problems.add(
          "V" + migration.getVersion() + " (" + migration.getDescription() + ") is missing");
    }
    if (!problems.isEmpty()) {
      throw new IllegalStateException(
          "The database schema isn't ready for this version: "
              + String.join(", ", problems)
              + ". Run the migrations first (MigrateDatabase), or set lattice.postgres.migrations ="
              + " apply.");
    }
  }

  private static int millis(Config config, String path) {
    return Math.toIntExact(config.getDuration(path).toMillis());
  }

  /** The connection pool, shared with JPA ({@code JpaDatabase}), after the migrations have run. */
  public DataSource dataSource() {
    return dataSource;
  }

  /** Runs a query and maps every row. */
  public <T> List<T> query(String sql, Row<T> row, Object... parameters) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement statement = prepare(connection, sql, parameters);
        ResultSet results = statement.executeQuery()) {
      List<T> rows = new ArrayList<>();
      while (results.next()) {
        rows.add(row.map(results));
      }
      return rows;
    } catch (SQLException e) {
      throw new StorageException(sql, e);
    }
  }

  /** Runs a query and maps the first row, if any. */
  public <T> Optional<T> queryOne(String sql, Row<T> row, Object... parameters) {
    List<T> rows = query(sql, row, parameters);
    return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
  }

  /** Runs an insert, update or delete; returns the number of rows changed. */
  public int update(String sql, Object... parameters) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement statement = prepare(connection, sql, parameters)) {
      return statement.executeUpdate();
    } catch (SQLException e) {
      throw new StorageException(sql, e);
    }
  }

  private static PreparedStatement prepare(Connection connection, String sql, Object... parameters)
      throws SQLException {
    PreparedStatement statement = connection.prepareStatement(sql);
    for (int i = 0; i < parameters.length; i++) {
      Object value = parameters[i];
      if (value instanceof Instant instant) {
        statement.setObject(i + 1, instant.atOffset(ZoneOffset.UTC));
      } else if (value instanceof Duration duration) {
        statement.setDouble(i + 1, duration.toMillis() / 1000.0);
      } else {
        statement.setObject(i + 1, value);
      }
    }
    return statement;
  }

  /** A {@code timestamptz} column as an {@link Instant} (null stays null). */
  public static Instant instant(ResultSet row, String column) throws SQLException {
    OffsetDateTime value = row.getObject(column, OffsetDateTime.class);
    return value == null ? null : value.toInstant();
  }

  /**
   * A failed statement. The SQL is included; parameter values are not, since they may be secret.
   */
  public static final class StorageException extends RuntimeException {
    StorageException(String sql, SQLException cause) {
      super("PostgreSQL statement failed: " + sql.strip().replaceAll("\\s+", " "), cause);
    }
  }
}
