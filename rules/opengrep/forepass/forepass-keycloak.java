// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: eb72a9ff-431b-42a3-bf7b-bf5111678c05
// Created: 2026

// COMPONENT: ForePassOpengrepKeycloakRuleTests
// PURPOSE: The planted cases and safe cases of forepass-keycloak.yaml, for `opengrep test`. Each "ruleid" line must
//   give a finding of that rule, and each "ok" line must give none. The code follows Keycloak 26.8.3's public API.
// RELATES: [[ForePassOpengrepKeycloakRules]]

package org.example.extension;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.ProtocolMapperUtils;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.representations.IDToken;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager.AuthResult;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;

// A provider that serves its own endpoints and never checks the caller.
class OpenResource implements RealmResourceProvider {
    private final KeycloakSession session;

    OpenResource(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    // ruleid: forepass.keycloak.realm-resource-without-caller-check
    @GET
    @Path("users")
    public Response users() {
        return Response.ok(session.users().getUsersCount(session.getContext().getRealm())).build();
    }

    // ruleid: forepass.keycloak.realm-resource-without-caller-check
    @POST
    @Path("reset")
    public Response reset() {
        return Response.noContent().build();
    }

    @Override
    public void close() {
    }
}

// A provider that authenticates the caller, as Keycloak's SCIM resource does.
class CheckedResource implements RealmResourceProvider {
    private final KeycloakSession session;

    CheckedResource(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    // ok: forepass.keycloak.realm-resource-without-caller-check
    @GET
    @Path("users")
    public Response users() {
        AuthResult auth = new AppAuthManager.BearerTokenAuthenticator(session).authenticate();
        if (auth == null) {
            return Response.status(Response.Status.UNAUTHORIZED).build();
        }
        return Response.ok().build();
    }

    @Override
    public void close() {
    }
}

// A provider that returns another resource class. The check can be in that class, in another file.
class DelegatingResource implements RealmResourceProvider {
    private final KeycloakSession session;

    DelegatingResource(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return new CheckedResource(session);
    }

    // ok: forepass.keycloak.realm-resource-without-caller-check
    @GET
    public Response unused() {
        return Response.ok().build();
    }

    @Override
    public void close() {
    }
}

class Authenticators {
    void restart(AuthenticationFlowContext context) {
        // ruleid: forepass.keycloak.authenticator-clears-user
        context.clearUser();
        // ok: forepass.keycloak.authenticator-clears-user
        context.resetFlow();
    }

    void select(AuthenticationFlowContext context, UserModel user) {
        // ruleid: forepass.keycloak.authenticator-sets-session-user
        context.getAuthenticationSession().setAuthenticatedUser(user);
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        // ruleid: forepass.keycloak.authenticator-sets-session-user
        authSession.setAuthenticatedUser(user);
        // ok: forepass.keycloak.authenticator-sets-session-user
        context.setUser(user);
    }

    // A grant that creates its own authentication session is not an authenticator.
    void grant(AuthenticationSessionModel authSession, UserModel user) {
        // ok: forepass.keycloak.authenticator-sets-session-user
        authSession.setAuthenticatedUser(user);
    }

    // A bean with a method of the same name is not Keycloak's flow.
    void bean(Account account) {
        // ok: forepass.keycloak.authenticator-clears-user
        account.clearUser();
    }
}

class Account {
    void clearUser() {
    }
}

// A mapper that copies the upstream access token into a claim.
class UpstreamTokenMapper extends AbstractOIDCProtocolMapper {
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession) {
        // ruleid: forepass.keycloak.mapper-copies-broker-credential
        String upstream = userSession.getNote("FEDERATED_ACCESS_TOKEN");
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, upstream);
    }

    protected void setLinkedClaim(IDToken token, ProtocolMapperModel mappingModel, FederatedIdentityModel link) {
        // ruleid: forepass.keycloak.mapper-copies-broker-credential
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, link.getToken());
    }
}

// A mapper that maps the session note that its settings name, as Keycloak's mapper did before the fix.
class ConfiguredNoteMapper extends AbstractOIDCProtocolMapper {
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession) {
        String noteName = mappingModel.getConfig().get("user.session.note");
        // ruleid: forepass.keycloak.mapper-copies-broker-credential
        String value = userSession.getNote(noteName);
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, value);
    }

    protected void setInlineClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession) {
        // ruleid: forepass.keycloak.mapper-copies-broker-credential
        String value = userSession.getNote(mappingModel.getConfig().get("user.session.note"));
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, value);
    }
}

// The fixed form: the class refuses the broker's notes, as Keycloak 26.8.3's mapper does.
class CheckedNoteMapper extends AbstractOIDCProtocolMapper {
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession) {
        String noteName = resolveNoteName(mappingModel);
        if (noteName == null) {
            return;
        }
        // ok: forepass.keycloak.mapper-copies-broker-credential
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, userSession.getNote(noteName));
    }

    private static String resolveNoteName(ProtocolMapperModel mappingModel) {
        String noteName = mappingModel.getConfig().get("user.session.note");
        return ProtocolMapperUtils.isRestrictedUserSessionNote(noteName) ? null : noteName;
    }
}

// A mapper that maps a fixed note that holds no credential.
class FixedNoteMapper extends AbstractOIDCProtocolMapper {
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession) {
        // ok: forepass.keycloak.mapper-copies-broker-credential
        OIDCAttributeMapperHelper.mapClaim(token, mappingModel, userSession.getNote("login_hint"));
    }
}
