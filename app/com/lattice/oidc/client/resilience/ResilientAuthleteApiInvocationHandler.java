package com.lattice.oidc.client.resilience;

import com.authlete.common.api.AuthleteApi;
import com.authlete.common.api.AuthleteApiException;
import com.authlete.common.dto.IntrospectionResponse;
import com.authlete.common.dto.RevocationRequest;
import com.authlete.common.dto.StandardIntrospectionResponse;
import com.lattice.oidc.client.resilience.AuthleteCacheableMethods.CachePolicy;
import com.lattice.oidc.common.JsonHelpers;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The {@link InvocationHandler} behind the resilient {@link AuthleteApi} proxy.
 *
 * <p>Every call to the wrapped {@code AuthleteApi} flows through {@link #invoke} which applies, in
 * order, four practices:
 *
 * <ol>
 *   <li><b>Caching</b> &mdash; a fresh cached response for an idempotent read is returned without
 *       calling Authlete.
 *   <li><b>Circuit breaking</b> &mdash; when the per-method breaker is open, the call fails fast,
 *       serving stale cached data when available.
 *   <li><b>Conditional retry</b> &mdash; only transient failures (429/5xx/no response) are retried;
 *       permanent 4xx errors propagate immediately.
 *   <li><b>Exponential backoff with jitter</b> &mdash; the wait before each retry grows
 *       exponentially (honouring {@code RateLimit-Reset} on 429), bounded by a total retry budget.
 * </ol>
 *
 * <p>Other behaviour:
 *
 * <ul>
 *   <li><b>Writes are retried only when Authlete certainly didn't process them</b> (a 429, or no
 *       connection at all). After a read timeout or a 5xx the request was already sent, so for a
 *       write such as {@code authorizationIssue} or {@code token} the first attempt may have taken
 *       effect, and a retry could redeem an authorization code twice. Reads are retried on any
 *       transient failure.
 *   <li><b>Cached clients are evicted when a client changes</b> (update, delete, secret rotation),
 *       because Lattice's console edits clients.
 *   <li><b>A {@link ResilienceListener}</b> reports cache hits, stale responses, retries and
 *       refused calls, for metrics.
 * </ul>
 */
class ResilientAuthleteApiInvocationHandler implements InvocationHandler {
  private static final Logger logger =
      LoggerFactory.getLogger(ResilientAuthleteApiInvocationHandler.class);

  private final AuthleteApi delegate;
  private final AuthleteCacheableMethods cacheable;
  private final AuthleteResponseCache cache;
  private final AuthleteRetryPolicy retry;
  private final AuthleteBackoff backoff;
  private final AuthleteCircuitBreakerRegistry breakers;

  private final boolean cacheEnabled;
  private final boolean retryEnabled;
  private final boolean breakerEnabled;
  private final int maxAttempts;
  private final long maxTotalMillis;
  private final long configuredStaleMillis;
  private final ResilienceListener listener;

  ResilientAuthleteApiInvocationHandler(
      AuthleteApi delegate, ResilienceConfig config, ResilienceListener listener) {
    this.delegate = delegate;
    this.listener = listener;
    this.cacheable = new AuthleteCacheableMethods(config);
    this.configuredStaleMillis = config.getCacheStaleMillis();
    this.cache = new AuthleteResponseCache(configuredStaleMillis, config.getCacheMaxEntries());
    this.retry = new AuthleteRetryPolicy();
    this.backoff =
        new AuthleteBackoff(
            config.getRetryBaseDelayMillis(),
            config.getRetryMaxTotalMillis(),
            config.getRetryJitterMillis());
    this.breakers = new AuthleteCircuitBreakerRegistry(config);

    this.cacheEnabled = config.isCacheEnabled();
    this.retryEnabled = config.isRetryEnabled();
    this.breakerEnabled = config.isBreakerEnabled();
    this.maxAttempts = Math.max(1, config.getRetryMaxAttempts());
    this.maxTotalMillis = config.getRetryMaxTotalMillis();
  }

  @Override
  public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
    // Methods inherited from Object (equals/hashCode/toString) are handled
    // locally and never forwarded to Authlete.
    if (method.getDeclaringClass() == Object.class) {
      return invokeObjectMethod(proxy, method, args);
    }

    CachePolicy policy = cacheEnabled ? cacheable.policyFor(method, args) : null;

    // (1) Serve a fresh cached response without touching the network.
    if (policy != null) {
      Object fresh = cache.getFresh(policy.key);

      if (fresh != null) {
        listener.event(method.getName(), "cache_hit");
        return fresh;
      }
    }

    AuthleteCircuitBreaker breaker = breakerEnabled ? breakers.forMethod(method.getName()) : null;

    long start = System.currentTimeMillis();
    int attempt = 0;
    AuthleteApiException lastError = null;

    while (true) {
      attempt++;

      // (2) Circuit breaker gate: fail fast when open.
      if (breaker != null && !breaker.allowRequest()) {
        Object stale = serveStale(policy, method, "circuit open");

        if (stale != null) {
          return stale;
        }

        listener.event(method.getName(), "rejected");
        throw (lastError != null) ? lastError : circuitOpenException(method);
      }

      try {
        Object result = method.invoke(delegate, args);

        if (breaker != null) {
          breaker.recordSuccess();
        }

        if (policy != null) {
          cacheResult(policy, result);
        }

        // Best-effort local eviction: once a revocation goes through,
        // this instance must stop serving cached introspection results
        // that still report the token as active.
        if (cacheEnabled) {
          if ("revocation".equals(method.getName())) {
            evictIntrospectionEntriesForRevokedToken(args);
          } else if ("tokenRevoke".equals(method.getName())
              || "tokenDelete".equals(method.getName())) {
            cache.removeIf(
                key ->
                    key.startsWith("introspection::") || key.startsWith("standardIntrospection::"));
          }
        }

        // The console edits clients; don't show a stale copy afterwards.
        if (cacheEnabled && changesClient(method)) {
          cache.removeIf(key -> key.startsWith("getClient::"));
        }

        return result;
      } catch (InvocationTargetException ite) {
        Throwable cause = ite.getCause();

        // Only AuthleteApiException participates in retry/breaker logic;
        // anything else is an unexpected error and is propagated as-is,
        // after releasing any half-open trial slot reserved by
        // allowRequest() (the error says nothing about backend health).
        if (!(cause instanceof AuthleteApiException)) {
          if (breaker != null) {
            breaker.releaseTrial();
          }

          throw (cause != null) ? cause : ite;
        }

        AuthleteApiException ae = (AuthleteApiException) cause;
        lastError = ae;

        int status = ae.getStatusCode();
        boolean isTransient = retry.isTransient(status);

        // (3) Only transient failures count toward the breaker. A
        // permanent 4xx proves the backend is up and answering, so it
        // counts as a success (closing a half-open breaker and
        // releasing the trial slot).
        if (breaker != null) {
          if (isTransient) {
            breaker.recordFailure();
          } else {
            breaker.recordSuccess();
          }
        }

        // (4) Retry transient failures with exponential backoff, within budget.
        // A write only when Authlete certainly didn't process it.
        boolean retryable =
            isTransient && (isRead(method) || status == 429 || retry.isConnectFailure(ae));

        if (retryEnabled && retryable && attempt < maxAttempts) {
          Long reset = (status == 429) ? retry.rateLimitResetMillis(ae.getResponseHeaders()) : null;

          long delay = backoff.delayMillis(attempt, reset);
          long elapsed = System.currentTimeMillis() - start;

          if (elapsed + delay <= maxTotalMillis) {
            logger.debug(
                "Authlete API {} failed (status={}, attempt={}); retrying in {} ms.",
                method.getName(),
                status,
                attempt,
                delay);

            if (sleep(delay)) {
              listener.event(method.getName(), "retry");
              continue;
            }
          }
        }

        // Exhausted retries (or permanent error): try a stale fallback for
        // transient failures, otherwise surface the original exception.
        if (isTransient) {
          Object stale = serveStale(policy, method, "transient failure, retries exhausted");

          if (stale != null) {
            return stale;
          }
        }

        throw ae;
      }
    }
  }

  /**
   * Stores a freshly fetched value in the cache, capping both fresh TTL and stale fallback duration
   * by the token's expiry for introspection responses so an expired token is never served as active
   * during an Authlete outage.
   */
  private void cacheResult(CachePolicy policy, Object result) {
    long ttl = policy.ttlMillis;
    long stale = configuredStaleMillis;
    if (policy.capByTokenExpiry) {
      long expiresAtMillis = tokenExpiresAtMillis(result);
      if (expiresAtMillis > 0) {
        long untilExpiry = expiresAtMillis - System.currentTimeMillis();
        if (untilExpiry <= 0) {
          return;
        }
        ttl = Math.min(ttl, untilExpiry);
        stale = Math.min(stale, Math.max(0L, untilExpiry - ttl));
      } else if (result instanceof StandardIntrospectionResponse) {
        // Without a parseable exp (e.g. encrypted/signed JWT or inactive response), never serve
        // stale beyond the fresh TTL.
        stale = 0L;
      }
    }
    cache.put(policy.key, result, ttl, stale);
  }

  private static long tokenExpiresAtMillis(Object result) {
    if (result instanceof IntrospectionResponse ir) {
      return ir.getExpiresAt();
    }
    if (result instanceof StandardIntrospectionResponse sir
        && sir.getAction() == StandardIntrospectionResponse.Action.OK
        && sir.getResponseContent() != null) {
      try {
        Map<String, Object> body = JsonHelpers.readMap(sir.getResponseContent());
        Object exp = body.get("exp");
        if (exp instanceof Number n && n.longValue() > 0) {
          return n.longValue() * 1000L;
        }
      } catch (RuntimeException e) {
        return 0L;
      }
    }
    return 0L;
  }

  /**
   * Drop every cached introspection entry for the token named in a successful revocation request,
   * so this instance stops reporting the token as active right away instead of waiting for the TTL.
   *
   * <p>Introspection cache keys start with the raw token, so a prefix match finds all of them;
   * standard-introspection keys embed the token inside the form parameters, so a contains match is
   * used there. This is best-effort and local only: other instances still rely on the short TTL,
   * and a refresh-token revocation cannot evict the access tokens Authlete revokes alongside it.
   */
  private void evictIntrospectionEntriesForRevokedToken(Object[] args) {
    String token = revokedToken(args);

    if (token == null || token.isEmpty()) {
      return;
    }

    String prefix = "introspection::" + token + "|";
    String encodedToken = URLEncoder.encode(token, StandardCharsets.UTF_8);

    int removed =
        cache.removeIf(
            key ->
                key.startsWith(prefix)
                    || (key.startsWith("standardIntrospection::")
                        && (key.contains(token) || key.contains(encodedToken))));

    if (removed > 0) {
      logger.debug("Evicted {} cached introspection entries for a revoked token.", removed);
    }
  }

  /**
   * Extract the {@code token} request parameter from the revocation request's form-encoded
   * parameters, or {@code null} if absent.
   */
  private static String revokedToken(Object[] args) {
    if (args == null || args.length == 0 || !(args[0] instanceof RevocationRequest)) {
      return null;
    }

    String parameters = ((RevocationRequest) args[0]).getParameters();

    if (parameters == null) {
      return null;
    }

    for (String pair : parameters.split("&")) {
      int eq = pair.indexOf('=');

      if (eq < 0 || !"token".equals(pair.substring(0, eq))) {
        continue;
      }

      String value = pair.substring(eq + 1);

      try {
        return URLDecoder.decode(value, "UTF-8");
      } catch (UnsupportedEncodingException e) {
        // UTF-8 is always supported; fall back to the raw value.
        return value;
      }
    }

    return null;
  }

  private Object serveStale(CachePolicy policy, Method method, String reason) {
    if (policy == null) {
      return null;
    }

    Object stale = cache.getStale(policy.key);

    if (stale != null) {
      logger.warn(
          "Serving stale cached response for Authlete API {} ({}).", method.getName(), reason);
      listener.event(method.getName(), "stale");
    }

    return stale;
  }

  /**
   * Sleep for the given duration. Returns {@code false} if interrupted, in which case the caller
   * should stop retrying.
   */
  private boolean sleep(long millis) {
    if (millis <= 0) {
      return true;
    }

    try {
      Thread.sleep(millis);
      return true;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  /**
   * Whether the method only reads. Reads may be retried on any transient failure; writes only when
   * they certainly weren't processed.
   */
  static boolean isRead(Method method) {
    String name = method.getName();

    return name.startsWith("get")
        || name.equals("introspection")
        || name.equals("standardIntrospection")
        || name.equals("credentialIssuerMetadata")
        || name.equals("credentialIssuerJwks");
  }

  /** Whether the method changes a client (so cached clients are stale). */
  static boolean changesClient(Method method) {
    String name = method.getName();

    return !name.startsWith("get") && name.contains("Client") && !name.contains("Authorization");
  }

  /** Underlying non-resilient client (for active health probes that must bypass caching). */
  AuthleteApi delegate() {
    return delegate;
  }

  /** How many per-method breakers are open right now. */
  int openBreakers() {
    return breakers.openCount();
  }

  private static AuthleteApiException circuitOpenException(Method method) {
    return new AuthleteApiException(
        "Circuit breaker is open for Authlete API '"
            + method.getName()
            + "'; failing fast to protect the service.",
        503,
        "Service Unavailable",
        null);
  }

  private Object invokeObjectMethod(Object proxy, Method method, Object[] args) {
    switch (method.getName()) {
      case "equals":
        return proxy == args[0];

      case "hashCode":
        return System.identityHashCode(proxy);

      case "toString":
      default:
        return "ResilientAuthleteApi[" + delegate + "]";
    }
  }
}
