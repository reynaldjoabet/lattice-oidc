package com.lattice.oidc.stores.postgres;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/**
 * A real PostgreSQL for the storage tests: one Docker container per test JVM (Testcontainers), and
 * a fresh database for every caller of {@link #newDatabase}.
 *
 * <p>The migrations run once, into a template database, which then refuses connections (a database
 * with an open connection can't be copied). Each new database is a copy of it ({@code CREATE
 * DATABASE ... TEMPLATE}, a few milliseconds), so tests never share rows and need no cleanup. The
 * test servers start with {@code lattice.postgres.migrations = check}, as in production: they find
 * the schema already migrated.
 *
 * <p>Needs a running Docker; Testcontainers removes the container when the JVM exits ({@code Test /
 * fork := true} in build.sbt gives each test run its own JVM).
 */
public final class TestPostgres {

  /** The image deploy/compose/compose.yaml runs, pinned by tag and digest; change both together. */
  private static final String IMAGE =
      "postgres:19.0@sha256:a3b48114862b375a73475637947e96ac529f8833eb805f85e9b3c7257e5f03e8";

  private static final String TEMPLATE = "lattice_template";

  private static PostgreSQLContainer server;

  private TestPostgres() {}

  private static synchronized PostgreSQLContainer server() {
    if (server == null) {
      if (!DockerClientFactory.instance().isDockerAvailable()) {
        throw new IllegalStateException(
            "The PostgreSQL store tests need Docker, and no Docker daemon answered. Start Docker.");
      }
      PostgreSQLContainer container =
          // A name with both a tag and a digest isn't recognised as "postgres" by Testcontainers'
          // image check, so it is declared explicitly.
          new PostgreSQLContainer(
                  DockerImageName.parse(IMAGE).asCompatibleSubstituteFor("postgres"))
              // Docker publishes the port on the local network: no well-known password.
              .withPassword(UUID.randomUUID().toString())
              // Every test app has a pool of its own.
              .withCommand("postgres", "-c", "fsync=off", "-c", "max_connections=300");
      container.start();
      createTemplate(container);
      server = container;
    }
    return server;
  }

  /** Runs the real migrations once, into the database every test database is copied from. */
  private static void createTemplate(PostgreSQLContainer container) {
    execute(container, "CREATE DATABASE " + TEMPLATE);
    PostgresDatabase.flyway(
            Flyway.configure()
                .dataSource(
                    url(container, TEMPLATE), container.getUsername(), container.getPassword()))
        .migrate();
    execute(container, "ALTER DATABASE " + TEMPLATE + " WITH ALLOW_CONNECTIONS false");
  }

  private static void execute(PostgreSQLContainer container, String sql) {
    try (Connection connection =
            DriverManager.getConnection(
                container.getJdbcUrl(), container.getUsername(), container.getPassword());
        Statement statement = connection.createStatement()) {
      statement.execute(sql);
    } catch (SQLException e) {
      throw new IllegalStateException("Could not run: " + sql, e);
    }
  }

  private static String url(PostgreSQLContainer container, String database) {
    return "jdbc:postgresql://"
        + container.getHost()
        + ":"
        + container.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT)
        + "/"
        + database;
  }

  /** A new, migrated database, and Lattice's configuration for using it. */
  public static Map<String, Object> newDatabase() {
    PostgreSQLContainer server = server();
    String name = "lattice_" + UUID.randomUUID().toString().replace("-", "");
    execute(server, "CREATE DATABASE " + name + " TEMPLATE " + TEMPLATE);
    return Map.of(
        "lattice.storage", "postgres",
        "lattice.postgres.url", url(server, name),
        "lattice.postgres.username", server.getUsername(),
        "lattice.postgres.password", server.getPassword(),
        "lattice.postgres.migrations", "check");
  }
}
