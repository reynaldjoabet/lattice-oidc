package com.lattice.oidc.stores;

/** Single-use state and rate-limit counters in memory (one server: development and tests). */
public class InMemoryShortLivedStoresTest extends ShortLivedStoresContract {

  private static final EphemeralStore ENTRIES = new InMemoryEphemeralStore();
  private static final CounterStore COUNTERS = new InMemoryCounterStore();

  @Override
  protected EphemeralStore entries() {
    return ENTRIES;
  }

  @Override
  protected CounterStore counters() {
    return COUNTERS;
  }
}
