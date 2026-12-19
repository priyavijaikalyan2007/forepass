# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 789a65fe-088e-4d0b-b7c5-197e0f566064
# Created: 2026

# COMPONENT: ForePassKeycloakSpiData
# PURPOSE: Pins the provider factory interfaces and abstract bases of Keycloak 26.8.3.
# RELATES: [[ForePassJavaServicesCheck]]
# FLOW: java_services -> FACTORY_INTERFACES / FACTORY_BASES -> is a class a provider factory
# SECURITY: Data, and one helper that reads a parsed pom chain.

"""The provider factory types of Keycloak 26.8.3.

`FACTORY_INTERFACES` joins two lists, read from the Keycloak 26.8.3 source
outside its test modules, the admin client, and the adapters:

- the class that `getProviderFactoryClass()` returns in each of the 160 SPIs
  that a `META-INF/services/org.keycloak.provider.Spi` file registers
- the name of each `META-INF/services` file that Keycloak ships under
  `src/main/resources`. One of them, `ClusterEventStoreProviderFactory`, has no
  SPI class

Some do not end in `Factory`, such as `ProtocolMapper` and
`SamlAuthenticationPreprocessor`. `org.keycloak.provider.ProviderLoaderFactory`
is left out, because it loads providers and is not an SPI.

`FACTORY_BASES` maps an abstract base class that extensions often extend to
the factory interface it implements, as each class declares it.

`SERVER_ARTIFACTS` holds each `org.keycloak` artifact that the server ships.
It is the closure of `keycloak-quarkus-server` over the dependencies of the
26.8.3 module poms, leaving out the test, provided, and optional ones. The
admin client, the test framework, and the adapters are not in it.
"""

from pathlib import Path

from forepass.runners.code_security import maven_pom

KEYCLOAK_VERSION = "26.8.3"

FACTORY_INTERFACES = frozenset(
    {
        "org.keycloak.authentication.AuthenticatorFactory",
        "org.keycloak.authentication.ClientAuthenticatorFactory",
        "org.keycloak.authentication.FormActionFactory",
        "org.keycloak.authentication.FormAuthenticatorFactory",
        "org.keycloak.authentication.RequiredActionFactory",
        "org.keycloak.authentication.actiontoken.ActionTokenHandlerFactory",
        "org.keycloak.authentication.otp.OTPApplicationProviderFactory",
        "org.keycloak.authorization.AuthorizationProviderFactory",
        "org.keycloak.authorization.policy.provider.PolicyProviderFactory",
        "org.keycloak.authorization.store.AuthorizationStoreFactory",
        "org.keycloak.broker.provider.IdentityProviderFactory",
        "org.keycloak.broker.provider.IdentityProviderMapper",
        "org.keycloak.broker.social.SocialIdentityProviderFactory",
        "org.keycloak.cache.AlternativeLookupProviderFactory",
        "org.keycloak.cache.LocalCacheProviderFactory",
        "org.keycloak.client.clienttype.ClientTypeManagerFactory",
        "org.keycloak.client.clienttype.ClientTypeProviderFactory",
        "org.keycloak.cluster.ClusterEventStoreProviderFactory",
        "org.keycloak.cluster.ClusterProviderFactory",
        "org.keycloak.component.ComponentFactoryProviderFactory",
        "org.keycloak.connections.httpclient.HttpClientFactory",
        "org.keycloak.connections.infinispan.InfinispanConnectionProviderFactory",
        "org.keycloak.connections.jpa.JpaConnectionProviderFactory",
        "org.keycloak.connections.jpa.entityprovider.JpaEntityProviderFactory",
        "org.keycloak.connections.jpa.updater.JpaUpdaterProviderFactory",
        "org.keycloak.connections.jpa.updater.liquibase.conn.LiquibaseConnectionProviderFactory",
        "org.keycloak.cookie.CookieProviderFactory",
        "org.keycloak.credential.CredentialProviderFactory",
        "org.keycloak.credential.hash.PasswordHashProviderFactory",
        "org.keycloak.crl.CrlStorageProviderFactory",
        "org.keycloak.crypto.CekManagementProviderFactory",
        "org.keycloak.crypto.ClientSignatureVerifierProviderFactory",
        "org.keycloak.crypto.ContentEncryptionProviderFactory",
        "org.keycloak.crypto.HashProviderFactory",
        "org.keycloak.crypto.SignatureProviderFactory",
        "org.keycloak.deployment.DeployedConfigurationsProviderFactory",
        "org.keycloak.device.DeviceRepresentationProviderFactory",
        "org.keycloak.email.EmailSenderProviderFactory",
        "org.keycloak.email.EmailTemplateProviderFactory",
        "org.keycloak.encoding.ResourceEncodingProviderFactory",
        "org.keycloak.events.EventListenerProviderFactory",
        "org.keycloak.events.EventStoreProviderFactory",
        "org.keycloak.executors.ExecutorsProviderFactory",
        "org.keycloak.exportimport.ClientDescriptionConverterFactory",
        "org.keycloak.exportimport.ExportProviderFactory",
        "org.keycloak.exportimport.ImportProviderFactory",
        "org.keycloak.forms.login.LoginFormsProviderFactory",
        "org.keycloak.headers.SecurityHeadersProviderFactory",
        "org.keycloak.health.LoadBalancerCheckProviderFactory",
        "org.keycloak.keys.KeyProviderFactory",
        "org.keycloak.keys.PublicKeyStorageProviderFactory",
        "org.keycloak.locale.LocaleSelectorProviderFactory",
        "org.keycloak.locale.LocaleUpdaterProviderFactory",
        "org.keycloak.logging.MappedDiagnosticContextProviderFactory",
        "org.keycloak.migration.MigrationProviderFactory",
        "org.keycloak.models.ClientProviderFactory",
        "org.keycloak.models.ClientScopeProviderFactory",
        "org.keycloak.models.DeploymentStateProviderFactory",
        "org.keycloak.models.GroupProviderFactory",
        "org.keycloak.models.IdentityProviderStorageProviderFactory",
        "org.keycloak.models.OAuth2DeviceUserCodeProviderFactory",
        "org.keycloak.models.RealmProviderFactory",
        "org.keycloak.models.RevokedTokenProviderFactory",
        "org.keycloak.models.RoleProviderFactory",
        "org.keycloak.models.SingleUseObjectProviderFactory",
        "org.keycloak.models.UserLoginFailureProviderFactory",
        "org.keycloak.models.UserProviderFactory",
        "org.keycloak.models.UserSessionProviderFactory",
        "org.keycloak.models.cache.CacheCrlProviderFactory",
        "org.keycloak.models.cache.CachePublicKeyProviderFactory",
        "org.keycloak.models.cache.CacheRealmProviderFactory",
        "org.keycloak.models.cache.UserCacheProviderFactory",
        "org.keycloak.models.cache.authorization.CachedStoreProviderFactory",
        "org.keycloak.models.dblock.DBLockProviderFactory",
        "org.keycloak.models.session.RevokedTokensPersisterProviderFactory",
        "org.keycloak.models.session.UserSessionPersisterProviderFactory",
        "org.keycloak.models.sessions.infinispan.transaction.InfinispanTransactionProviderFactory",
        "org.keycloak.models.workflow.WorkflowConditionProviderFactory",
        "org.keycloak.models.workflow.WorkflowEventProviderFactory",
        "org.keycloak.models.workflow.WorkflowProviderFactory",
        "org.keycloak.models.workflow.WorkflowStateProviderFactory",
        "org.keycloak.models.workflow.WorkflowStepProviderFactory",
        "org.keycloak.organization.OrganizationProviderFactory",
        "org.keycloak.policy.PasswordPolicyManagerProviderFactory",
        "org.keycloak.policy.PasswordPolicyProviderFactory",
        "org.keycloak.protocol.ClientInstallationProvider",
        "org.keycloak.protocol.LoginProtocolFactory",
        "org.keycloak.protocol.ProtocolMapper",
        "org.keycloak.protocol.oauth2.cimd.provider.ClientIdMetadataDocumentProviderFactory",
        "org.keycloak.protocol.oid4vc.issuance.credentialbuilder.CredentialBuilderFactory",
        "org.keycloak.protocol.oid4vc.issuance.credentialoffer.CredentialOfferProviderFactory",
        "org.keycloak.protocol.oid4vc.issuance.credentialoffer.CredentialOfferStorageFactory",
        "org.keycloak.protocol.oid4vc.issuance.credentialoffer.preauth.PreAuthCodeHandlerFactory",
        "org.keycloak.protocol.oid4vc.issuance.keybinding.CNonceHandlerFactory",
        "org.keycloak.protocol.oid4vc.issuance.keybinding.ProofValidatorFactory",
        "org.keycloak.protocol.oid4vc.issuance.signing.CredentialSignerFactory",
        "org.keycloak.protocol.oidc.TokenExchangeProviderFactory",
        "org.keycloak.protocol.oidc.TokenIntrospectionProviderFactory",
        "org.keycloak.protocol.oidc.encode.TokenContextEncoderProviderFactory",
        "org.keycloak.protocol.oidc.endpoints.AuthorizationEndpointCheckProviderFactory",
        "org.keycloak.protocol.oidc.ext.OIDCExtProviderFactory",
        "org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory",
        "org.keycloak.protocol.oidc.grants.ciba.channel.AuthenticationChannelProviderFactory",
        "org.keycloak.protocol.oidc.grants.ciba.resolvers.CIBALoginUserResolverFactory",
        "org.keycloak.protocol.oidc.rar.AuthorizationDetailsProcessorFactory",
        "org.keycloak.protocol.oidc.rar.AuthorizationRequestParserProviderFactory",
        "org.keycloak.protocol.oidc.refresh.RefreshTokenProviderFactory",
        "org.keycloak.protocol.oidc.scope.ParameterizedScopeTypeProvider",
        "org.keycloak.protocol.oidc.token.TokenPostProcessorFactory",
        "org.keycloak.protocol.oidc.verifier.TokenVerifierProviderFactory",
        "org.keycloak.protocol.saml.ArtifactResolverFactory",
        "org.keycloak.protocol.saml.preprocessor.SamlAuthenticationPreprocessor",
        "org.keycloak.provider.ExceptionConverter",
        "org.keycloak.scim.resource.spi.ScimResourceTypeProviderFactory",
        "org.keycloak.scripting.ScriptingProviderFactory",
        "org.keycloak.securityprofile.SecurityProfileProviderFactory",
        "org.keycloak.services.clientpolicy.ClientPolicyManagerFactory",
        "org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProviderFactory",
        "org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory",
        "org.keycloak.services.clientregistration.ClientRegistrationProviderFactory",
        "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicyFactory",
        "org.keycloak.services.cors.CorsFactory",
        "org.keycloak.services.managers.BruteForceProtectorFactory",
        "org.keycloak.services.managers.RealmManagerProviderFactory",
        "org.keycloak.services.resource.AccountResourceProviderFactory",
        "org.keycloak.services.resource.RealmResourceProviderFactory",
        "org.keycloak.services.resources.admin.ext.AdminRealmResourceProviderFactory",
        "org.keycloak.services.ui.extend.UiPageProviderFactory",
        "org.keycloak.services.ui.extend.UiTabProviderFactory",
        "org.keycloak.services.x509.X509ClientCertificateLookupFactory",
        "org.keycloak.sessions.AuthenticationSessionProviderFactory",
        "org.keycloak.sessions.StickySessionEncoderProviderFactory",
        "org.keycloak.spi.infinispan.CacheEmbeddedConfigProviderFactory",
        "org.keycloak.spi.infinispan.CacheRemoteConfigProviderFactory",
        "org.keycloak.spi.infinispan.JGroupsCertificateProviderFactory",
        "org.keycloak.ssf.event.SsfEventProviderFactory",
        "org.keycloak.ssf.transmitter.SsfTransmitterProviderFactory",
        "org.keycloak.storage.DatastoreProviderFactory",
        "org.keycloak.storage.UserStorageProviderFactory",
        "org.keycloak.storage.client.ClientStorageProviderFactory",
        "org.keycloak.storage.clientscope.ClientScopeStorageProviderFactory",
        "org.keycloak.storage.configuration.ServerConfigStorageProviderFactory",
        "org.keycloak.storage.federated.UserFederatedStorageProviderFactory",
        "org.keycloak.storage.group.GroupStorageProviderFactory",
        "org.keycloak.storage.ldap.mappers.LDAPStorageMapperFactory",
        "org.keycloak.storage.role.RoleStorageProviderFactory",
        "org.keycloak.theme.ThemeManagerFactory",
        "org.keycloak.theme.ThemeProviderFactory",
        "org.keycloak.theme.ThemeResourceProviderFactory",
        "org.keycloak.theme.ThemeSelectorProviderFactory",
        "org.keycloak.theme.freemarker.FreeMarkerProviderFactory",
        "org.keycloak.timer.TimerProviderFactory",
        "org.keycloak.tracing.TracingProviderFactory",
        "org.keycloak.transaction.JtaTransactionManagerLookup",
        "org.keycloak.truststore.TruststoreProviderFactory",
        "org.keycloak.urls.HostnameProviderFactory",
        "org.keycloak.userprofile.UserProfileProviderFactory",
        "org.keycloak.validate.ValidatorFactory",
        "org.keycloak.validation.ClientValidationProviderFactory",
        "org.keycloak.vault.VaultProviderFactory",
        "org.keycloak.wellknown.WellKnownProviderFactory",
    }
)

_IDENTITY_PROVIDER_MAPPER = "org.keycloak.broker.provider.IdentityProviderMapper"

FACTORY_BASES = {
    "org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper": "org.keycloak.protocol.ProtocolMapper",
    "org.keycloak.protocol.saml.mappers.AbstractSAMLProtocolMapper": "org.keycloak.protocol.ProtocolMapper",
    "org.keycloak.broker.provider.AbstractIdentityProviderMapper": _IDENTITY_PROVIDER_MAPPER,
    "org.keycloak.broker.oidc.mappers.AbstractClaimMapper": _IDENTITY_PROVIDER_MAPPER,
    "org.keycloak.broker.oidc.mappers.AbstractClaimToGroupMapper": _IDENTITY_PROVIDER_MAPPER,
    "org.keycloak.services.clientregistration.policy.AbstractClientRegistrationPolicyFactory": (
        "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicyFactory"
    ),
}

SERVER_ARTIFACTS = frozenset(
    {
        "keycloak-account-ui",
        "keycloak-admin-ui",
        "keycloak-admin-v2-api",
        "keycloak-admin-v2-services",
        "keycloak-authz-policy-common",
        "keycloak-authzen-services",
        "keycloak-common",
        "keycloak-config-api",
        "keycloak-core",
        "keycloak-crypto-default",
        "keycloak-crypto-fips1402",
        "keycloak-ipatuura-federation",
        "keycloak-kerberos-federation",
        "keycloak-ldap-federation",
        "keycloak-model-infinispan",
        "keycloak-model-jpa",
        "keycloak-model-storage",
        "keycloak-model-storage-private",
        "keycloak-model-storage-services",
        "keycloak-quarkus-server",
        "keycloak-rest-admin-ui-ext",
        "keycloak-saml-core",
        "keycloak-saml-core-public",
        "keycloak-scim-core",
        "keycloak-scim-model",
        "keycloak-scim-services",
        "keycloak-server-spi",
        "keycloak-server-spi-private",
        "keycloak-services",
        "keycloak-ssf-core",
        "keycloak-ssf-services",
        "keycloak-ssf-transmitter",
        "keycloak-sssd-federation",
        "keycloak-themes",
        "keycloak-themes-vendor",
    }
)


# Keycloak's root pom. Each module of Keycloak's own source inherits from it, except its BOMs, which inherit
# from the BOM parent.
KEYCLOAK_ROOT = ("org.keycloak", "keycloak-parent")
KEYCLOAK_ROOTS = frozenset({KEYCLOAK_ROOT, ("org.keycloak.bom", "keycloak-bom-parent")})


def builds_keycloak(chain: list[tuple[Path, maven_pom.Element]]) -> bool:
    """Returns whether a pom chain, nearest first, reaches one of Keycloak's own root poms in the target.

    A module whose chain reaches `org.keycloak:keycloak-parent` or `org.keycloak.bom:keycloak-bom-parent` as a
    pom of the target is part of Keycloak's own source. An extension may name such a pom as a parent from a
    repository, which does not count.

    Args:
        chain: Pairs of a pom path and its root element, as maven_pom.parent_chain returns them.
    """
    for _, project in chain:
        parent = project.child("parent")
        group = project.text_of("groupId") or (parent.text_of("groupId") if parent is not None else "")
        if (group, project.text_of("artifactId")) in KEYCLOAK_ROOTS:
            return True
    return False
