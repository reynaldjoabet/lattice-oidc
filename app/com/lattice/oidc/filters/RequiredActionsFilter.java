package com.lattice.oidc.filters;

import com.lattice.oidc.client.AuthleteExecutionContext;
import com.lattice.oidc.security.RequiredActions;
import com.lattice.oidc.security.UserSessions;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import org.apache.pekko.stream.Materializer;
import org.apache.pekko.util.ByteString;
import play.libs.streams.Accumulator;
import play.mvc.EssentialAction;
import play.mvc.EssentialFilter;
import play.mvc.Result;
import play.mvc.Results;

/**
 * Sends a signed-in user with pending {@link RequiredActions} to them before the account, approval,
 * console, device and credential-offer pages. The pages that complete the actions (and sign-in,
 * sign-out and recovery) stay reachable. Consent pages are gated by the authorization flow itself,
 * which knows the pending request to return to.
 */
@Singleton
public final class RequiredActionsFilter extends EssentialFilter {

  /** Gated path prefixes, and where the user continues afterwards. */
  private static final Map<String, String> GATED =
      Map.of(
          "/account", "account",
          "/ciba", "ciba",
          "/admin", "admin",
          "/api/device/verification", "device",
          "/api/device/complete", "device",
          "/api/offer/issue", "offer");

  /** Path prefixes reachable even with pending actions (matched on path segment boundary). */
  private static final List<String> ALLOWED_PREFIXES =
      List.of(
          "/account/actions",
          "/account/verify-email",
          "/account/recover",
          "/account/reset",
          "/account/login");

  /** Exact paths reachable even with pending actions (excludes e.g. /account/two-step/remove). */
  private static final Set<String> ALLOWED_EXACT = Set.of("/account/two-step");

  private final UserSessions sessions;
  private final RequiredActions actions;
  private final AuthleteExecutionContext executionContext;
  private final Materializer materializer;

  @Inject
  public RequiredActionsFilter(
      UserSessions sessions,
      RequiredActions actions,
      AuthleteExecutionContext executionContext,
      Materializer materializer) {
    this.sessions = sessions;
    this.actions = actions;
    this.executionContext = executionContext;
    this.materializer = materializer;
  }

  @Override
  public EssentialAction apply(EssentialAction next) {
    return EssentialAction.of(
        request -> {
          String path = request.path();
          String destination = destination(path);
          if (destination == null || isAllowed(path)) {
            return next.apply(request);
          }
          // Avoid blocking Play's default dispatcher while checking the session store.
          CompletableFuture<Accumulator<ByteString, Result>> checked =
              CompletableFuture.supplyAsync(
                  () ->
                      sessions
                          .current(request)
                          .filter(state -> !actions.pending(state.user()).isEmpty())
                          .<Accumulator<ByteString, Result>>map(
                              state ->
                                  Accumulator.done(
                                      Results.seeOther(
                                          com.lattice.oidc.controllers.routes
                                              .RequiredActionsController.page(destination)
                                              .url())))
                          .orElseGet(() -> next.apply(request)),
                  executionContext.current());
          return Accumulator.flatten(checked, materializer);
        });
  }

  private static boolean isAllowed(String path) {
    if (ALLOWED_EXACT.contains(path)) {
      return true;
    }
    for (String prefix : ALLOWED_PREFIXES) {
      if (path.equals(prefix) || path.startsWith(prefix + "/")) {
        return true;
      }
    }
    return false;
  }

  private static String destination(String path) {
    for (Map.Entry<String, String> gated : GATED.entrySet()) {
      if (path.equals(gated.getKey()) || path.startsWith(gated.getKey() + "/")) {
        return gated.getValue();
      }
    }
    return null;
  }
}
