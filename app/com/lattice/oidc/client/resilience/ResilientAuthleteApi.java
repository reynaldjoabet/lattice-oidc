package com.lattice.oidc.client.resilience;

import com.authlete.common.api.AuthleteApi;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.function.IntSupplier;

/**
 * Wraps the Authlete client in the resilience layer: response caching with stale fallback, retries
 * with exponential backoff and jitter, and a circuit breaker per Authlete method. See {@link
 * ResilientAuthleteApiInvocationHandler} for the behaviour.
 */
public final class ResilientAuthleteApi {

  /** The wrapped client, and how many breakers are open (for a metric). */
  public record Wrapped(AuthleteApi api, IntSupplier openBreakers) {}

  private ResilientAuthleteApi() {}

  public static Wrapped wrap(
      AuthleteApi delegate, ResilienceConfig config, ResilienceListener listener) {
    if (!config.isEnabled()) {
      return new Wrapped(delegate, () -> 0);
    }
    ResilientAuthleteApiInvocationHandler handler =
        new ResilientAuthleteApiInvocationHandler(delegate, config, listener);
    AuthleteApi api =
        (AuthleteApi)
            Proxy.newProxyInstance(
                AuthleteApi.class.getClassLoader(), new Class<?>[] {AuthleteApi.class}, handler);
    return new Wrapped(api, handler::openBreakers);
  }

  /**
   * Returns the underlying client behind the resilience proxy (bypassing cache and stale fallback),
   * or {@code api} itself if it is not wrapped. Used by active health checks so outages are
   * detected immediately instead of being masked by cached responses.
   */
  public static AuthleteApi unwrap(AuthleteApi api) {
    if (api != null && Proxy.isProxyClass(api.getClass())) {
      InvocationHandler handler = Proxy.getInvocationHandler(api);
      if (handler instanceof ResilientAuthleteApiInvocationHandler resilient) {
        return resilient.delegate();
      }
    }
    return api;
  }
}
