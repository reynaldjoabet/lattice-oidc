package com.lattice.oidc.stores.postgres;

import com.lattice.oidc.stores.CounterStore;
import com.lattice.oidc.stores.EphemeralStore;
import com.lattice.oidc.stores.ShortLivedStoresContract;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import play.Application;
import play.test.Helpers;

/**
 * Single-use state and rate-limit counters in PostgreSQL ({@code lattice.short-lived-state =
 * storage}).
 */
public class PostgresShortLivedStoresTest extends ShortLivedStoresContract {

  private static Application app;
  private static EphemeralStore entries;
  private static CounterStore counters;

  @BeforeClass
  public static void start() {
    app = PostgresApp.start();
    entries = app.injector().instanceOf(EphemeralStore.class);
    counters = app.injector().instanceOf(CounterStore.class);
  }

  @AfterClass
  public static void stop() {
    Helpers.stop(app);
  }

  @Override
  protected EphemeralStore entries() {
    return entries;
  }

  @Override
  protected CounterStore counters() {
    return counters;
  }
}
