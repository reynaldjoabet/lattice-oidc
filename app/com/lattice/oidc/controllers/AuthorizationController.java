package com.lattice.oidc.controllers;

import com.authlete.common.dto.AuthorizationFailRequest.Reason;
import com.authlete.common.dto.AuthorizationRequest;
import com.authlete.common.dto.AuthorizationResponse;
import com.authlete.common.types.Prompt;
import com.lattice.oidc.common.LatticeConfig;
import com.lattice.oidc.common.ObbSupport;
import com.lattice.oidc.common.Requests;
import com.lattice.oidc.common.Responses;
import com.lattice.oidc.handlers.AuthorizationHandler;
import com.lattice.oidc.handlers.IdentityProviders;
import com.lattice.oidc.models.AuthorizationInteraction;
import com.lattice.oidc.models.AuthorizationPage;
import com.lattice.oidc.models.ObbConsentView;
import com.lattice.oidc.models.User;
import com.lattice.oidc.security.AuditService;
import com.lattice.oidc.security.Interactions;
import com.lattice.oidc.security.LoginService;
import com.lattice.oidc.security.Passkeys;
import com.lattice.oidc.security.UserSessions;
import com.lattice.oidc.security.UserSessions.LoginState;
import com.lattice.oidc.stores.AppConsentStore;
import com.lattice.oidc.stores.ConsentStore;
import jakarta.inject.Inject;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletionStage;
import play.mvc.Http;
import play.mvc.Result;

/**
 * An implementation of the OAuth 2.0 authorization endpoint with OpenID Connect support, and of the
 * endpoint that receives the end-user's decision from the authorization (consent) page.
 *
 * <ul>
 *   <li>{@code GET|POST /api/authorization}
 *   <li>{@code POST /api/authorization/decision}
 * </ul>
 *
 * <p>The end-user interaction has two steps: sign in (skipped when a reusable login session
 * exists), then consent. Both pages post to the decision endpoint.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1">RFC 6749, 3.1.
 *     Authorization Endpoint</a>
 * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint">OpenID
 *     Connect Core 1.0, 3.1.2. Authorization Endpoint (Authorization Code Flow)</a>
 * @see <a
 *     href="https://openid.net/specs/openid-connect-core-1_0.html#ImplicitAuthorizationEndpoint">OpenID
 *     Connect Core 1.0, 3.2.2. Authorization Endpoint (Implicit Flow)</a>
 * @see <a
 *     href="https://openid.net/specs/openid-connect-core-1_0.html#HybridAuthorizationEndpoint">OpenID
 *     Connect Core 1.0, 3.3.2. Authorization Endpoint (Hybrid Flow)</a>
 */
public final class AuthorizationController extends BaseController {

  static final String KIND = "authz";

  private final UserSessions sessions;
  private final Interactions interactions;
  private final LoginService login;
  private final AuthorizationHandler service;
  private final IdentityProviders identityProviders;
  private final ConsentStore consents;
  private final LatticeConfig config;
  private final Passkeys passkeys;
  private final SignInFlow flow;
  private final com.lattice.oidc.stores.UserStore users;

  @Inject private AppConsentStore appConsents;

  @Inject
  public AuthorizationController(
      UserSessions sessions,
      Interactions interactions,
      LoginService login,
      AuthorizationHandler service,
      IdentityProviders identityProviders,
      ConsentStore consents,
      LatticeConfig config,
      Passkeys passkeys,
      SignInFlow flow,
      com.lattice.oidc.stores.UserStore users) {
    this.sessions = sessions;
    this.interactions = interactions;
    this.login = login;
    this.service = service;
    this.identityProviders = identityProviders;
    this.consents = consents;
    this.config = config;
    this.passkeys = passkeys;
    this.flow = flow;
    this.users = users;
  }

  /**
   * The authorization endpoint for the {@code GET} method.
   *
   * <p>RFC 6749, 3.1 Authorization Endpoint says that the authorization endpoint MUST support the
   * {@code GET} method. The query string is passed to Authlete exactly as received.
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1">RFC 6749, 3.1
   *     Authorization Endpoint</a>
   */
  public CompletionStage<Result> get(Http.Request request) {
    return async(() -> authorize(request, Requests.rawQuery(request)));
  }

  /**
   * The authorization endpoint for the {@code POST} method.
   *
   * <p>RFC 6749, 3.1 Authorization Endpoint says that the authorization endpoint MAY support the
   * {@code POST} method. In addition, OpenID Connect Core 1.0, 3.1.2.1. Authentication Request says
   * that the authorization endpoint MUST support the {@code POST} method.
   */
  public CompletionStage<Result> post(Http.Request request) {
    return async(() -> authorize(request, Requests.encode(Requests.form(request))));
  }

  /** Handle the authorization request. */
  private Result authorize(Http.Request request, String parameters) {
    // Call Authlete's /api/auth/authorization API.
    AuthorizationResponse response =
        api().authorization(new AuthorizationRequest().setParameters(parameters));
    // The content of the response to the client application.
    // The format of the content varies depending on the action.
    String content = response.getResponseContent();
    // 'action' in the response denotes the next action which
    // this service implementation should take. Dispatch according to the action.
    return switch (response.getAction()) {
      // Process the authorization request with user interaction.
      case INTERACTION -> interaction(request, response);
      // Process the authorization request without user interaction.
      // The flow reaches here only when the authorization request
      // contained prompt=none.
      case NO_INTERACTION -> noInteraction(request, response);
      // 302 Found
      case LOCATION -> Responses.location(content);
      // 200 OK (response_mode=form_post)
      case FORM -> Responses.form(content);
      // 400 Bad Request
      case BAD_REQUEST -> Responses.badRequest(content);
      // 500 Internal Server Error
      case INTERNAL_SERVER_ERROR -> Responses.serverError(content);
      // This never happens.
      default -> throw unknownAction("/auth/authorization", response.getAction());
    };
  }

  /**
   * Shows the sign-in page, or the consent page when the current login session can be reused, for
   * the end-user to grant authorization to the client application.
   *
   * <p>The state needed to process the decision is stored server-side, keyed by Authlete's ticket
   * and bound to this browser. The current login session is offered only when the request allows
   * reusing it (see {@link #reusableSession}).
   */
  private Result interaction(Http.Request request, AuthorizationResponse info) {
    Optional<LoginState> current = reusableSession(request, info);
    Optional<String> shown = current.map(loginState -> loginState.user().displayName());
    AuthorizationPage page =
        AuthorizationPage.from(info, shown, identityProviders.links())
            .withObbConsent(obbConsent(info));
    // Signed in: what the user approved for this app before, so the page asks only for what's new.
    Optional<AppConsentStore.AppConsent> approved =
        current.flatMap(
            state -> appConsents.find(state.user().getSubject(), info.getClient().getClientId()));
    if (approved.isPresent()) {
      page = page.withApproved(approved.get().scopes(), approved.get().claims());
    }
    AuthorizationInteraction pending =
        AuthorizationInteraction.from(
            info, page, current.map(loginState -> loginState.user().getSubject()).orElse(null));
    // Signed in and the app asks for nothing new: no page at all.
    if (current.isPresent()
        && alreadyApproved(pending, current.get().user(), current.get().acr())) {
      return issueApproved(request, pending, null, grant(current.get()), Map.of());
    }
    String browserId = sessions.browserId(request);
    interactions.put(KIND, info.getTicket(), browserId, pending);
    return sessions.withBrowserId(Pages.authorization(request, page, 200), request, browserId);
  }

  /** The Open Banking consent referenced by a {@code consent:...} scope, for the consent page. */
  private Optional<ObbConsentView> obbConsent(AuthorizationResponse info) {
    if (!config.obbEnabled() || info.getScopes() == null) {
      return Optional.empty();
    }
    String scope =
        ObbSupport.consentScope(
            Arrays.stream(info.getScopes()).map(s -> s.getName()).toArray(String[]::new));
    if (scope == null) {
      return Optional.empty();
    }
    return consents
        .find(scope.substring("consent:".length()))
        .map(consent -> ObbConsentView.of(consent, ObbSupport.SAMPLE_ACCOUNT_LABEL));
  }

  /**
   * The current login session if the authorization request permits reusing it: not when {@code
   * prompt=login} is included, not when the authentication is older than {@code max_age}, and not
   * when a specific subject is requested and the logged-in user is someone else.
   */
  private Optional<LoginState> reusableSession(Http.Request request, AuthorizationResponse info) {
    Optional<LoginState> current = sessions.current(request);
    if (current.isEmpty()) {
      return current;
    }
    Prompt[] prompts = info.getPrompts();
    // prompt=login forces re-authentication.
    if (prompts != null && Arrays.asList(prompts).contains(Prompt.LOGIN)) {
      return Optional.empty();
    }
    // The maximum authentication age has elapsed.
    if (info.getMaxAge() > 0
        && System.currentTimeMillis() / 1000L - current.get().authTime() > info.getMaxAge()) {
      return Optional.empty();
    }
    // The current user is different from the requested subject.
    if (info.getSubject() != null && !info.getSubject().equals(current.get().user().getSubject())) {
      return Optional.empty();
    }
    return current;
  }

  /**
   * Processes an authorization request that contained {@code prompt=none}: the response must be
   * issued from the existing login session without showing any page, or the request must fail with
   * the precise reason ({@code login_required} etc.).
   *
   * <p>When prompt=none is contained in an authorization request, response.getClaims() returns
   * null. This means that user claims don't have to be collected. In other words, if an
   * authorization request contains prompt=none and requests user claims at the same time, Authlete
   * regards such a request as illegal, because Authlete does not provide any means to pre-configure
   * consent for claims. See the description about prompt=none in "OpenID Connect Core 1.0, 3.1.2.1.
   * Authentication Request" for details.
   */
  private Result noInteraction(Http.Request request, AuthorizationResponse info) {
    // Check 1. End-User Authentication
    // A user must have logged in.
    Optional<LoginState> current = sessions.current(request);
    if (current.isEmpty()) {
      return service.fail(info.getTicket(), Reason.NOT_LOGGED_IN);
    }
    LoginState state = current.get();
    // Check 2. Max Age
    // If a maximum authentication age is requested and it has elapsed, fail.
    if (info.getMaxAge() > 0
        && System.currentTimeMillis() / 1000L - state.authTime() > info.getMaxAge()) {
      return service.fail(info.getTicket(), Reason.EXCEEDS_MAX_AGE);
    }
    // Pending required actions need the user's interaction.
    if (flow.gate(state.user(), "account").isPresent()) {
      return service.fail(info.getTicket(), Reason.INTERACTION_REQUIRED);
    }
    AuthorizationInteraction interaction =
        AuthorizationInteraction.from(info, null, state.user().getSubject());
    // Check 3. Consent: without a page, only what the user already approved for this app
    // (OpenID Connect Core 3.1.2.6, consent_required).
    if (!interaction.approvalCanBeRemembered()
        || !appConsents.covers(
            state.user().getSubject(),
            interaction.clientId(),
            interaction.scopeSet(),
            interaction.claimSet())) {
      return service.fail(info.getTicket(), Reason.CONSENT_REQUIRED);
    }
    // Check 4. Subject and Check 5. ACR are performed by AuthorizationHandler.issue(): the
    // requested subject must match the current user, and an essential ACR must be satisfied.
    // Issue
    return service.issue(
        interaction,
        new AuthorizationHandler.Grant(
            state.user(), state.authTime(), state.sessionId(), state.acr()));
  }

  /**
   * Processes a request from the sign-in or consent page.
   *
   * <ul>
   *   <li>{@code login} (sign-in page): authenticate with {@code loginId} and {@code password},
   *       then show the consent page. A wrong pair shows the sign-in page again with an error.
   *   <li>{@code switchAccount} (consent page): show the sign-in page for this request.
   *   <li>{@code denied}: reject the request.
   *   <li>{@code authorized}: issue for the signed-in user. A {@code loginId} and {@code password}
   *       sent together with it sign in and authorize in one step.
   * </ul>
   *
   * <p>The authorization request stays pending until it is authorized or denied.
   *
   * @return A response to the user agent. Basically, the response will trigger redirection to the
   *     client's redirect endpoint.
   */
  public CompletionStage<Result> decision(Http.Request request) {
    return async(() -> decide(request));
  }

  private Result decide(Http.Request request) {
    Map<String, String[]> form = Requests.form(request);
    String ticket = Requests.first(form, "ticket");
    String browserId = sessions.existingBrowserId(request).orElse(null);
    Optional<AuthorizationInteraction> found =
        interactions.get(KIND, ticket, browserId, AuthorizationInteraction.class);
    // The authorization request is unknown, expired, or was started in another browser.
    if (found.isEmpty()) {
      return Pages.message(
          request,
          400,
          "Request expired",
          "This authorization request is no longer valid. Please start again from the"
              + " application.");
    }
    AuthorizationInteraction interaction = found.get();

    // "Switch": show the sign-in page for this request. The existing session is not ended; it is
    // just no longer offered for this authorization request.
    if (form.containsKey("switchAccount")) {
      AuthorizationInteraction anonymous =
          interaction
              .withPage(interaction.page().withLoggedInAs(Optional.empty()).withError(null))
              .withShownSubject(null);
      interactions.put(KIND, ticket, browserId, anonymous);
      return rerender(request, anonymous, null, 200);
    }

    // Email-first sign-in: a work email whose domain belongs to an identity provider goes to that
    // provider; anything else continues to the password step for that identifier.
    if (form.containsKey("identify")) {
      String identifier =
          Optional.ofNullable(Requests.first(form, "identifier")).map(String::trim).orElse("");
      if (identifier.isEmpty()) {
        return rerender(request, interaction, "Enter your email or login ID.", 400);
      }
      var provider = identityProviders.forEmail(identifier);
      if (provider.isPresent()) {
        return Responses.of(
            200,
            views
                .html
                .oidc
                .homeRealm
                .render(
                    interaction.page(),
                    identifier,
                    provider.get().id(),
                    provider.get().name(),
                    request)
                .body(),
            Responses.HTML,
            null);
      }
      AuthorizationInteraction identified =
          interaction.withPage(interaction.page().withIdentifier(identifier).withError(null));
      interactions.put(KIND, ticket, browserId, identified);
      return rerender(request, identified, null, 200);
    }
    if (form.containsKey("changeIdentifier")) {
      AuthorizationInteraction reset =
          interaction
              .withPage(interaction.page().withIdentifier(null).withError(null))
              .withShownSubject(null);
      interactions.put(KIND, ticket, browserId, reset);
      return rerender(request, reset, null, 200);
    }

    // Password step: authenticate, then show the consent page for the signed-in user (or, first,
    // the offer to create a passkey).
    if (form.containsKey("login")) {
      String loginId = Requests.first(form, "loginId");
      LoginService.Result result =
          login.authenticate(loginId, Requests.first(form, "password"), request.remoteAddress());
      auditLogin(request, loginId, result);
      if (result.outcome() != LoginService.Outcome.SUCCESS) {
        // Stay on the password step for the same identifier.
        AuthorizationInteraction retry =
            interaction.withPage(interaction.page().withIdentifier(loginId)).withShownSubject(null);
        interactions.put(KIND, ticket, browserId, retry);
        return rerender(request, retry, failureMessage(result), 401);
      }
      // An authenticator app: ask for a code first; the sign-in continues in
      // SecondFactorController.
      if (flow.needsSecondFactor(result.user().get())) {
        return flow.challenge(
            request,
            result.user().get(),
            "Password",
            form.containsKey("rememberMe"),
            "authz:" + ticket,
            Optional.empty());
      }
      Map<String, String> sessionOut = new HashMap<>();
      long authTime = System.currentTimeMillis() / 1000L;
      String sessionId =
          sessions.login(
              result.user().get(),
              authTime,
              null,
              sessionOut,
              request,
              "Password",
              form.containsKey("rememberMe"));
      AuthorizationInteraction signedIn =
          interaction.shownTo(
              result.user().get(),
              appConsents.find(result.user().get().getSubject(), interaction.clientId()));
      interactions.put(KIND, ticket, browserId, signedIn);
      Optional<Result> gated = flow.gate(result.user().get(), "authz:" + ticket);
      if (gated.isPresent()) {
        return sessions.apply(gated.get(), request, sessionOut);
      }
      String subject = result.user().get().getSubject();
      if (passkeys.offerDue(subject)) {
        passkeys.markOffered(subject);
        return sessions.apply(
            Responses.of(
                200,
                views
                    .html
                    .oidc
                    .passkeyOffer
                    .render(signedIn.page(), result.user().get(), request)
                    .body(),
                Responses.HTML,
                null),
            request,
            sessionOut);
      }
      if (alreadyApproved(signedIn, result.user().get(), null)) {
        return issueApproved(
            request,
            signedIn,
            browserId,
            new AuthorizationHandler.Grant(result.user().get(), authTime, sessionId),
            sessionOut);
      }
      return sessions.apply(rerender(request, signedIn, null, 200), request, sessionOut);
    }

    // If the end-user did not grant authorization to the client application.
    // The end-user denied the authorization request.
    if (!form.containsKey("authorized")) {
      interactions.take(KIND, ticket, browserId, AuthorizationInteraction.class);
      audit.record(
          request, AuditService.Event.CONSENT_DENIED, "client_id", interaction.clientIdentifier());
      return service.fail(ticket, Reason.DENIED);
    }

    Map<String, String> sessionOut = new HashMap<>();
    AuthorizationHandler.Grant grant;
    // The subject (= unique identifier) of the end-user: either the one who logs in with this form,
    // or the one already logged in when the page was shown.
    String loginId = Requests.first(form, "loginId");
    if (loginId != null && !loginId.isBlank()) {
      LoginService.Result result =
          login.authenticate(loginId, Requests.first(form, "password"), request.remoteAddress());
      auditLogin(request, loginId, result);
      if (result.outcome() != LoginService.Outcome.SUCCESS) {
        return rerender(request, interaction.withShownSubject(null), failureMessage(result), 401);
      }
      if (flow.needsSecondFactor(result.user().get())) {
        return flow.challenge(
            request, result.user().get(), "Password", false, "authz:" + ticket, Optional.empty());
      }
      long authTime = System.currentTimeMillis() / 1000L;
      String sessionId =
          sessions.login(result.user().get(), authTime, null, sessionOut, request, "Password");
      Optional<Result> gated = flow.gate(result.user().get(), "authz:" + ticket);
      if (gated.isPresent()) {
        flow.showSignedIn(ticket, sessionOut.get(UserSessions.BROWSER_ID), result.user().get());
        return sessions.apply(gated.get(), request, sessionOut);
      }
      grant = new AuthorizationHandler.Grant(result.user().get(), authTime, sessionId);
    } else {
      Optional<LoginState> current = sessions.current(request);
      if (current.isEmpty()
          || interaction.shownSubject() == null
          || !interaction.shownSubject().equals(current.get().user().getSubject())) {
        // The end-user is not authenticated: back to the sign-in page.
        AuthorizationInteraction anonymous =
            interaction
                .withPage(interaction.page().withLoggedInAs(Optional.empty()))
                .withShownSubject(null);
        interactions.put(KIND, ticket, browserId, anonymous);
        return rerender(request, anonymous, "Please sign in.", 401);
      }
      LoginState loginState = current.get();
      Optional<Result> gated = flow.gate(loginState.user(), "authz:" + ticket);
      if (gated.isPresent()) {
        return gated.get();
      }
      // The app requires a passkey-level sign-in that this session doesn't have: step up first.
      if (needsStepUp(interaction, loginState.acr())
          && passkeys.hasPasskeys(loginState.user().getSubject())) {
        return Responses.of(
            200,
            views.html.oidc.stepUp.render(interaction.page(), request).body(),
            Responses.HTML,
            null);
      }
      grant =
          new AuthorizationHandler.Grant(
              loginState.user(), loginState.authTime(), loginState.sessionId(), loginState.acr());
    }

    // Authorize the authorization request. The ticket is single-use, so the pending state is
    // removed first.
    interactions.take(KIND, ticket, browserId, AuthorizationInteraction.class);
    audit.record(
        request,
        AuditService.Event.CONSENT_GRANTED,
        "subject",
        grant.user().getSubject(),
        "client_id",
        interaction.clientIdentifier());
    if (interaction.approvalCanBeRemembered()) {
      appConsents.approve(
          grant.user().getSubject(),
          interaction.clientId(),
          interaction.scopeSet(),
          interaction.claimSet());
    }
    return sessions.apply(service.issue(interaction, grant), request, sessionOut);
  }

  /**
   * Shows the current step of a pending authorization request again: used after a passkey sign-in
   * or "Not now" on the passkey offer. When the user already approved this app earlier, issues the
   * authorization response directly.
   */
  public CompletionStage<Result> continueAuthorization(Http.Request request, String ticket) {
    return async(
        () -> {
          String browserId = sessions.existingBrowserId(request).orElse(null);
          Optional<AuthorizationInteraction> found =
              interactions.get(KIND, ticket, browserId, AuthorizationInteraction.class);
          if (found.isEmpty()) {
            return Pages.message(
                request,
                400,
                "Request expired",
                "This authorization request is no longer valid. Please start again from the"
                    + " application.");
          }
          AuthorizationInteraction interaction = found.get();
          Optional<LoginState> current = sessions.current(request);
          boolean signedInAsShown =
              current.isPresent()
                  && interaction.shownSubject() != null
                  && interaction.shownSubject().equals(current.get().user().getSubject());
          if (signedInAsShown
              && alreadyApproved(interaction, current.get().user(), current.get().acr())) {
            return issueApproved(request, interaction, browserId, grant(current.get()), Map.of());
          }
          return rerender(
              request,
              signedInAsShown ? interaction : interaction.withShownSubject(null),
              null,
              200);
        });
  }

  /**
   * Whether the consent page can be skipped: the user already approved everything this request asks
   * for, the app didn't send {@code prompt=consent}, and nothing else must be shown first (required
   * actions, a passkey step-up).
   */
  private boolean alreadyApproved(
      AuthorizationInteraction interaction, User user, String sessionAcr) {
    return !interaction.consentPrompted()
        && interaction.approvalCanBeRemembered()
        && !needsStepUp(interaction, sessionAcr)
        && flow.gate(user, "authz:" + interaction.ticket()).isEmpty()
        && appConsents.covers(
            user.getSubject(),
            interaction.clientId(),
            interaction.scopeSet(),
            interaction.claimSet());
  }

  /** Issues on an earlier approval, without the consent page. */
  private Result issueApproved(
      Http.Request request,
      AuthorizationInteraction interaction,
      String browserId,
      AuthorizationHandler.Grant grant,
      Map<String, String> sessionOut) {
    if (browserId != null) {
      interactions.take(KIND, interaction.ticket(), browserId, AuthorizationInteraction.class);
    }
    audit.record(
        request,
        AuditService.Event.CONSENT_REUSED,
        "subject",
        grant.user().getSubject(),
        "client_id",
        interaction.clientIdentifier());
    return sessions.apply(service.issue(interaction, grant), request, sessionOut);
  }

  private static AuthorizationHandler.Grant grant(LoginState state) {
    return new AuthorizationHandler.Grant(
        state.user(), state.authTime(), state.sessionId(), state.acr());
  }

  /** Whether the request essentially requires the passkey ACR and the session has a weaker one. */
  private boolean needsStepUp(AuthorizationInteraction interaction, String sessionAcr) {
    return interaction.acrEssential()
        && interaction.acrs() != null
        && Arrays.asList(interaction.acrs()).contains(passkeys.acr())
        && !passkeys.acr().equals(sessionAcr);
  }

  /**
   * Displays the sign-in or consent page again, with a message (e.g. after a failed login). A
   * failed login always shows the sign-in page.
   */
  private Result rerender(
      Http.Request request, AuthorizationInteraction interaction, String message, int status) {
    AuthorizationPage page = interaction.page().withError(message);
    if (interaction.shownSubject() == null) {
      page = page.withLoggedInAs(Optional.empty());
    } else {
      // Signed in: required actions come before the consent page.
      Optional<Result> gated =
          users
              .bySubject(interaction.shownSubject())
              .flatMap(user -> flow.gate(user, "authz:" + interaction.ticket()));
      if (gated.isPresent()) {
        return gated.get();
      }
    }
    return Pages.authorization(request, page, status);
  }

  static String failureMessage(LoginService.Result result) {
    return switch (result.outcome()) {
      case LOCKED -> "Too many failed attempts. Try again later.";
      case UNAVAILABLE -> "Sign-in is temporarily unavailable. Please try again shortly.";
      default -> "Invalid login ID or password.";
    };
  }
}
