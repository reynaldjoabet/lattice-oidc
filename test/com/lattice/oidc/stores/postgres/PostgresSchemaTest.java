package com.lattice.oidc.stores.postgres;

import static com.lattice.oidc.stores.postgres.PostgresApp.unique;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.lattice.oidc.security.UserSessions;
import com.lattice.oidc.stores.EphemeralStore;
import com.lattice.oidc.stores.SessionStore;
import com.lattice.oidc.stores.SessionStore.Session;
import com.lattice.oidc.stores.jpa.JpaDatabase;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.Test;
import play.Application;
import play.test.Helpers;

/**
 * The schema and the queries around it: migrations run by the deployment and checked by the server,
 * the sessions' rounded "last seen" time, the batched cleanup, and how many statements a list of
 * sessions costs.
 */
public class PostgresSchemaTest {

  private static void sql(Map<String, Object> database, String statement) throws SQLException {
    try (Connection connection =
            DriverManager.getConnection(
                (String) database.get("lattice.postgres.url"),
                (String) database.get("lattice.postgres.username"),
                (String) database.get("lattice.postgres.password"));
        Statement s = connection.createStatement()) {
      s.execute(statement);
    }
  }

  private static Session session(
      String id, String subject, Instant created, Instant lastSeen, boolean rememberMe) {
    return new Session(
        id,
        subject,
        null,
        null,
        "password",
        created,
        lastSeen,
        created.plus(Duration.ofDays(30)),
        rememberMe);
  }

  // ---------------------------------------------------------------------------- migrations

  @Test
  public void aServerInCheckModeRefusesToStartWithoutAMigrationItNeeds() throws Exception {
    Map<String, Object> database = TestPostgres.newDatabase();
    sql(database, "DELETE FROM flyway_schema_history WHERE version = '7'");
    RuntimeException e =
        assertThrows(RuntimeException.class, () -> PostgresApp.start(database, Map.of()));
    Throwable cause = e;
    while (cause.getCause() != null && !(cause instanceof IllegalStateException)) {
      cause = cause.getCause();
    }
    assertTrue(cause.getMessage(), cause.getMessage().contains("V7"));
    assertTrue(cause.getMessage(), cause.getMessage().contains("missing"));
  }

  @Test
  public void aServerInCheckModeAcceptsASchemaANewerReleaseMigrated() throws Exception {
    // After a rollback, the database has migrations this release doesn't know.
    Map<String, Object> database = TestPostgres.newDatabase();
    sql(
        database,
        """
        INSERT INTO flyway_schema_history
          (installed_rank, version, description, type, script, checksum, installed_by, execution_time, success)
        VALUES (1000, '999', 'from a newer release', 'SQL', 'V999__newer.sql', 0, 'test', 0, true)
        """);
    Application app = PostgresApp.start(database, Map.of());
    Helpers.stop(app);
  }

  // ------------------------------------------------------------------------------ sessions

  @Test
  public void aSessionsBucketIsItsLastSeenTimeRoundedDown() {
    Application app = PostgresApp.start();
    try {
      SessionStore sessions = app.injector().instanceOf(SessionStore.class);
      Instant created = PostgresApp.now().minus(Duration.ofHours(2));
      String id = unique("s");
      sessions.create(session(id, "u", created, created.plus(Duration.ofMinutes(20)), false));
      assertEquals(
          "created: 20 minutes in rounds down to 15",
          created.plus(Duration.ofMinutes(15)),
          bucket(app, id));

      Instant now = PostgresApp.now();
      sessions.touch(id, now, Duration.ofMinutes(1));
      Instant bucket = bucket(app, id);
      assertFalse("never later than the exact time", bucket.isAfter(now));
      assertTrue("within one step of it", bucket.isAfter(now.minus(Duration.ofMinutes(15))));
      assertEquals(
          "a step boundary counted from created_at",
          0,
          Duration.between(created, bucket).toSeconds() % (15 * 60));
    } finally {
      Helpers.stop(app);
    }
  }

  private static Instant bucket(Application app, String id) {
    return app.injector()
        .instanceOf(PostgresDatabase.class)
        .queryOne(
            "SELECT last_seen_bucket FROM sessions WHERE id = ?",
            row -> row.getObject(1, java.time.OffsetDateTime.class).toInstant(),
            id)
        .orElseThrow();
  }

  @Test
  public void theCleanupDeletesIdleSessionsAndKeepsTheOthers() {
    Application app = PostgresApp.start();
    try {
      SessionStore sessions = app.injector().instanceOf(SessionStore.class);
      Instant now = PostgresApp.now();
      Instant twoHoursAgo = now.minus(Duration.ofHours(2));
      String idle = unique("idle");
      String remembered = unique("remembered");
      String active = unique("active");
      // Idle limits: 30 minutes, and 7 days with "keep me signed in" (application.conf).
      sessions.create(
          session(idle, "u", twoHoursAgo.minus(Duration.ofHours(1)), twoHoursAgo, false));
      sessions.create(
          session(remembered, "u", twoHoursAgo.minus(Duration.ofHours(1)), twoHoursAgo, true));
      sessions.create(session(active, "u", twoHoursAgo, now, false));

      app.injector().instanceOf(StorageCleanup.class).run();

      assertTrue("idle for 2 hours, limit 30 minutes", sessions.find(idle).isEmpty());
      assertTrue("kept: its limit is 7 days", sessions.find(remembered).isPresent());
      assertTrue("kept: seen just now", sessions.find(active).isPresent());
    } finally {
      Helpers.stop(app);
    }
  }

  @Test
  public void theCleanupWorksThroughABacklogLargerThanOneBatch() {
    Application app = PostgresApp.start();
    try {
      EphemeralStore entries = app.injector().instanceOf(EphemeralStore.class);
      PostgresDatabase database = app.injector().instanceOf(PostgresDatabase.class);
      String ns = unique("backlog");
      int backlog = StorageCleanup.BATCH * 2 + 500;
      database.update(
          """
          INSERT INTO ephemeral (namespace, key, value, expires_at)
          SELECT ?, 'k' || i, '{}', now() - interval '1 minute' FROM generate_series(1, ?) AS i
          """,
          ns,
          backlog);
      entries.put(ns, "live", null, null, "{}", Duration.ofMinutes(5));

      app.injector().instanceOf(StorageCleanup.class).run();

      assertEquals(
          Long.valueOf(1),
          database
              .queryOne(
                  "SELECT count(*) FROM ephemeral WHERE namespace = ?", row -> row.getLong(1), ns)
              .orElseThrow());
      assertTrue(entries.get(ns, "live").isPresent());
    } finally {
      Helpers.stop(app);
    }
  }

  // ------------------------------------------------------------------- statements per request

  @Test
  public void listingAnAccountsSessionsCostsTheSameWithTwoOrSixSessions() {
    Application app = PostgresApp.start(Map.of("lattice.postgres.count-statements", true));
    try {
      SessionStore sessions = app.injector().instanceOf(SessionStore.class);
      UserSessions userSessions = app.injector().instanceOf(UserSessions.class);
      JpaDatabase database = app.injector().instanceOf(JpaDatabase.class);
      long[] statements = new long[2];
      int[] counts = {2, 6};
      for (int i = 0; i < counts.length; i++) {
        String subject = unique("user");
        Instant now = PostgresApp.now();
        for (int n = 0; n < counts[i]; n++) {
          String id = unique("s");
          sessions.create(session(id, subject, now, now, false));
          sessions.addClient(id, "app-" + n);
        }
        long before = database.statements();
        assertEquals(counts[i], userSessions.sessionsOf(subject).size());
        statements[i] = database.statements() - before;
      }
      assertEquals(
          "statements for 2 sessions and for 6 (one per session would differ)",
          statements[0],
          statements[1]);
      assertTrue("counted at all", statements[0] > 0);
    } finally {
      Helpers.stop(app);
    }
  }
}
