package com.lattice.oidc.stores.redis;

import static com.lattice.oidc.OidcTestSupport.app;

import com.lattice.oidc.client.FakeAuthleteApi;
import com.lattice.oidc.stores.CounterStore;
import com.lattice.oidc.stores.EphemeralStore;
import com.lattice.oidc.stores.ShortLivedStoresContract;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import play.Application;
import play.test.Helpers;

/**
 * Single-use state and rate-limit counters in Redis ({@code lattice.short-lived-state = redis}).
 */
public class RedisShortLivedStoresTest extends ShortLivedStoresContract {

  private static Application app;
  private static EphemeralStore entries;
  private static CounterStore counters;

  @BeforeClass
  public static void start() {
    app = app(new FakeAuthleteApi(), TestRedis.settings());
    Helpers.start(app);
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
