package com.lattice.oidc.metrics;

import com.lattice.oidc.stores.SessionStore;
import io.micrometer.core.instrument.Gauge;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.concurrent.atomic.AtomicLong;

/**
 * {@code lattice_sessions_active}: login sessions within their lifetime, across every server.
 * Refreshed before a scrape, throttled by {@link Metrics#REFRESH_INTERVAL}.
 */
@Singleton
public final class SessionGauge {

  private final AtomicLong active = new AtomicLong();

  @Inject
  public SessionGauge(Metrics metrics, SessionStore sessions) {
    Gauge.builder("lattice.sessions.active", active, AtomicLong::get)
        .description("Login sessions within their lifetime, on every server")
        .register(metrics.registry());
    metrics.beforeScrape(() -> active.set(sessions.countActive()));
  }
}
