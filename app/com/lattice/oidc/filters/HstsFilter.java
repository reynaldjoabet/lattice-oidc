package com.lattice.oidc.filters;

import com.lattice.oidc.common.LatticeConfig;
import com.typesafe.config.Config;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.Optional;
import org.apache.pekko.util.ByteString;
import play.libs.streams.Accumulator;
import play.mvc.EssentialAction;
import play.mvc.EssentialFilter;
import play.mvc.Result;
import play.mvc.Results;

/**
 * HTTP Strict Transport Security (RFC 6797), enabled with {@code lattice.security.hsts.enabled}.
 * Plain-HTTP GET/HEAD requests are redirected to HTTPS (other methods are refused, since
 * redirecting a POST would leak its body over HTTP first); HTTPS responses carry the {@code
 * Strict-Transport-Security} header. Health probes and {@code /metrics} are exempt so that
 * orchestrators and Prometheus can reach pods over plain HTTP on the internal network.
 */
@Singleton
public final class HstsFilter extends EssentialFilter {

  private final boolean enabled;
  private final String headerValue;
  private final Optional<String> httpsBaseUrl;

  @Inject
  public HstsFilter(Config config, LatticeConfig lattice) {
    this.enabled = config.getBoolean("lattice.security.hsts.enabled");
    this.headerValue =
        "max-age="
            + config.getDuration("lattice.security.hsts.max-age").toSeconds()
            + "; includeSubDomains";
    this.httpsBaseUrl = lattice.publicBaseUrl().filter(url -> url.startsWith("https://"));
  }

  @Override
  public EssentialAction apply(EssentialAction next) {
    if (!enabled) {
      return next;
    }
    return EssentialAction.of(
        request -> {
          if (request.path().startsWith("/health/") || request.path().equals("/metrics")) {
            return next.apply(request);
          }
          if (!request.secure()) {
            boolean safe = request.method().equals("GET") || request.method().equals("HEAD");
            // Answered without reading the body: a POST over plain HTTP is refused, not redirected.
            String base = httpsBaseUrl.orElseGet(() -> "https://" + request.host());
            return Accumulator.<ByteString, Result>done(
                safe
                    ? Results.movedPermanently(base + request.uri())
                    : Results.status(403, "HTTPS is required."));
          }
          Accumulator<ByteString, Result> action = next.apply(request);
          return action.map(
              r -> r.withHeader("Strict-Transport-Security", headerValue), FilterSupport.DIRECT);
        });
  }
}
