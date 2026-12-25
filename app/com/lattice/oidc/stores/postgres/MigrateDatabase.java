package com.lattice.oidc.stores.postgres;

import com.typesafe.config.Config;
import com.typesafe.config.ConfigFactory;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Applies the schema migrations and exits: the deployment's step before a new version starts, with
 * {@code lattice.postgres.migrations = check} on the servers. It reads the same settings as the
 * server ({@code DATABASE_URL}, {@code DATABASE_USERNAME}, {@code DATABASE_PASSWORD}, or a file
 * given with {@code -Dconfig.file}).
 *
 * <p>In the Docker image: {@code bin/migrate-database}. Each migration works with the release
 * before it too, so the old servers keep running while it does. Running it twice is harmless:
 * Flyway applies each migration once, and several runs at the same time wait for one another.
 */
public final class MigrateDatabase {

  private static final Logger LOG = LoggerFactory.getLogger(MigrateDatabase.class);

  private MigrateDatabase() {}

  public static void main(String[] args) {
    Config postgres = ConfigFactory.load().getConfig("lattice.postgres");
    try {
      Flyway flyway =
          PostgresDatabase.flyway(
              Flyway.configure()
                  .dataSource(
                      postgres.getString("url"),
                      postgres.getString("username"),
                      postgres.getString("password"))
                  // The database may still be starting next to us (Compose, a new cluster): retry
                  // for about a minute and a half, waiting at most 10 seconds between attempts,
                  // then fail so the deployment reports it.
                  .connectRetries(10)
                  .connectRetriesInterval(10));
      MigrateResult result = flyway.migrate();
      LOG.info(
          "Database migrated: {} migration(s) applied, schema version {}",
          result.migrationsExecuted,
          result.targetSchemaVersion == null
              ? result.initialSchemaVersion
              : result.targetSchemaVersion);
      System.exit(0);
    } catch (RuntimeException e) {
      LOG.error("Database migration failed", e);
      System.exit(1);
    }
  }
}
