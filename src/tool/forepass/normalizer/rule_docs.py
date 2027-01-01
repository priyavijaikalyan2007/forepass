# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 27bb4d9a-693b-4f47-9ebe-2359fb48fb40
# Created: 2026

# COMPONENT: ForePassRuleDocs
# PURPOSE: Gives the address of a rule's own documentation, and the remedy of each taxonomy category, for the brief.
# RELATES: [[ForePassAgentBrief]] [[ForePassCategories]]
# FLOW: agent_brief -> rule_docs.address(finding) and rule_docs.remedy(rule, category) -> text
# SECURITY: Each address is a fixed scheme with a checked rule code, or a checked https address from the tool.

"""The documentation and the fix of a rule, for the agent brief (#514).

Each rule that ForePass writes has its own fix in OWN_REMEDIES. A rule of
another tool gets the fix of its category, and the tool's own page gives the
detail.

Bandit, Ruff, PMD, and KICS name their rule's page in their output. For a tool
that does not, the address follows the scheme that the tool documents.
ShellCheck prints its wiki address in its own output, and hadolint's README
links each rule's wiki page. Error Prone has a page for each bug pattern, Infer
lists each issue type on one page, and Microsoft documents each code analysis
rule. On 29 December 2026 each scheme gave the page of a real rule. A made-up
code gave a missing page or a page of another title. Infer's page has no anchor
for every type, so an Infer link can open at the top of the page.
"""

import re
from collections.abc import Callable

from forepass.normalizer.core import MergedFinding

# The rule code that each scheme takes, so that no other text can reach an address.
_SCHEMES = (
    (re.compile(r"shellcheck\.(SC\d{4})"), "https://www.shellcheck.net/wiki/{0}"),
    (re.compile(r"hadolint\.(DL\d{4})"), "https://github.com/hadolint/hadolint/wiki/{0}"),
    (re.compile(r"hadolint\.(SC\d{4})"), "https://www.shellcheck.net/wiki/{0}"),
    (re.compile(r"infer\.([A-Z][A-Z0-9_]{1,80})"), "https://fbinfer.com/docs/all-issue-types/#{lower}"),
    (re.compile(r"(?:dotnet\.)?(CA\d{4})"),
     "https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/{lower}"),
)
# Error Prone's checks have a page each, but NullAway is a plugin with no page there.
_ERROR_PRONE = re.compile(r"errorprone\.([A-Z][A-Za-z0-9]{1,80})")
_NO_ERROR_PRONE_PAGE = frozenset({"NullAway"})

# The remedy of a secret, whichever tool found it.
SECRET_REMEDY = (
    "Remove the secret from the code and rotate it at the provider. Store it in a secret manager and read it at"
    " runtime."
)
_SECRET_TOOLS = frozenset({"trufflehog", "gitleaks", "detect-secrets"})

# The remedy of each taxonomy category, for the rule of each finding in it. The message of each item and the rule's
# documentation give the detail.
CATEGORY_REMEDIES: dict[str, str] = {
    "1": "Replace the unsafe pattern that the message names with its safe form, so that untrusted data cannot reach"
         " it.",
    "2": "Remove the setting that weakens the system, or pin the dependency, image, or action to a reviewed version,"
         " as the message names.",
    "3": "Limit what the model and its tools can read and do, and check the data that reaches the model.",
    "4": "Guard the shared state that the message names with one lock or a thread-safe type. Release each lock on"
         " every path.",
    "5": "Make the code meet the contract that the message names, such as the rule for null, equality, or close.",
    "6": "Simplify or remove the code that the message names, so that it reads clearly and does one thing.",
    "7": "Move the code or the dependency so that each component uses only the components that the architecture"
         " allows.",
    "8": "Release or limit the resource that the message names, or replace the costly pattern with its efficient"
         " form.",
    "9": "Keep the personal or sensitive data that the message names out of logs and responses, and protect it at"
         " rest.",
    "10": "Add or correct the test or the documentation that the message names, so that it checks or describes the"
          " real behavior.",
    "11": "Validate and encode the input that the message names where it enters, before any use.",
    "12": "Follow the guide rule that the message names, such as a template or style rule.",
    "13": "Close or protect the exposed endpoint or header that the message names.",
    "14": "Change the cloud setting that the message names to its restricted value.",
    "15": "Tighten the identity setting that the message names, such as a role, a flow, or a session rule.",
    "16": "Add the limit, timeout, health check, or retry that the message names, so that the service survives a"
          " failure.",
    "17": "Make the write that the message names atomic or validated, so that no partial or wrong data stays.",
    "18": "Correct the markup that the message names, so that assistive technology can read and use it.",
    "19": "Correct the code that the message names, so that it does what it says.",
}


# The fix of each rule that ForePass writes. A test requires an entry for each such rule, and the language check
# reads each one.
OWN_REMEDIES: dict[str, str] = {
    # ForePass's Opengrep rules. Each fix repeats the last part of the rule's message.
    "forepass.ai.java.request-data-in-system-prompt":
        "Keep the system prompt fixed, and pass the request data in a separate user message.",
    "forepass.ai.java.parameter-in-system-prompt-template":
        "Pass user text through @UserMessage. Give the system prompt's variables only values that the code controls.",
    "forepass.ai.java.request-data-joined-with-instructions":
        "Put the instructions in a system message, and pass the request data alone in a user message.",
    "forepass.ai.java.model-output-in-dangerous-sink":
        "Treat the model's reply as untrusted input. Pass it as a bound parameter, check it against a list of allowed"
        " values, or encode it for HTML.",
    "forepass.ai.java.tool-argument-in-dangerous-call":
        "Give the tool only what its task needs. Use a fixed command or query with bound parameters, one folder for"
        " paths, or a list of allowed hosts.",
    "forepass.ai.java.model-from-unpinned-source":
        "Download a fixed revision of the model, check its SHA-256, and load the file by its path.",
    "forepass.ai.java.model-in-unsafe-format":
        "Load the model in a format that holds data only, such as ONNX or protobuf. Otherwise read it with an"
        " ObjectInputFilter that allows only the model's classes.",
    "forepass.ai.java.model-loaded-from-request-without-size-limit":
        "Check the size before the load, and allow only the models that the code names.",
    "forepass.ai.java.secret-in-prompt":
        "Remove the secret from the prompt. Give the model an identifier or a masked value in its place.",
    "forepass.ai.java.secret-in-system-prompt":
        "Remove the secret from the system prompt, and enforce each rule in code, not in the prompt's text.",
    "forepass.ai.java.model-call-without-token-limit":
        "Set a limit on the reply's tokens, such as maxTokens or maxCompletionTokens, and a rate limit for each user.",
    "forepass.ai.java.vector-search-without-tenant-filter":
        "Give the vector search the filter of the caller's tenant, as the other searches of the code do.",
    "forepass.java.redirect-built-by-concatenation":
        "Build the address with URI or UriBuilder, and check its host against the expected one, such as with"
        " Keycloak's RedirectUtils.verifyRedirectUri().",
    "forepass.java.token-parsed-without-signature-check":
        "Verify the token's signature before the code trusts its claims, such as with Keycloak's TokenVerifier and a"
        " key of the realm.",
    "forepass.java.in-memory-replay-guard":
        "Keep single-use values in a store that all instances share, such as Keycloak's SingleUseObjectProvider and"
        " its putIfAbsent().",
    "forepass.java.secret-in-log":
        "Log an identifier that is not secret in place of the value, such as the user's ID or the token's ID.",
    "forepass.java.outbound-call-without-timeout":
        "Set a connect timeout and a read or request timeout. In a Keycloak extension, use the realm's HTTP client.",
    "forepass.keycloak.realm-resource-without-caller-check":
        "Authenticate the caller, such as with AppAuthManager.BearerTokenAuthenticator, and check the caller's roles."
        " A ForePass comment can mark an endpoint that is public on purpose.",
    "forepass.keycloak.authenticator-clears-user":
        "Call context.resetFlow() in place of clearUser(), and return from the execution.",
    "forepass.keycloak.authenticator-sets-session-user":
        "Call context.setUser(user), which refuses a disabled user and a service account's user.",
    "forepass.keycloak.mapper-copies-broker-credential":
        "Map only the values that clients need, and refuse the broker's notes with"
        " ProtocolMapperUtils.isRestrictedUserSessionNote().",
    "forepass.logic.csharp.orderby-discards-sort":
        "Use ThenBy or ThenByDescending for the second key, so that the first sort stays.",
    "forepass.python.dangerous-eval":
        "Replace eval with a bounded parser or an explicit mapping, and never pass untrusted input to it.",
    "forepass.python.subprocess-shell-true":
        "Pass the arguments as a sequence, and call subprocess without shell=True.",
    "forepass.javascript.dangerous-eval":
        "Replace eval with a safe parser or an explicit mapping.",
    # ForePass's own records.
    "forepass.suppression-comment":
        "Check that the comment's reason still holds. Otherwise remove the comment and fix the finding that it hides.",
    "forepass.suppression-file":
        "Check that each entry of the file still holds. Otherwise remove the entry and fix the finding that it hides.",
    "dotnet.analyzer-disabled":
        "Enable the analyzer again, or record the reason for the choice in the accepted-risk register.",
    "dotnet.analyzer-failed":
        "Read the build's SARIF log for the analyzer's exception. Report it to the analyzer's authors, and check the "
        "project by hand for the rules of that analyzer until a fixed version is pinned.",
    "dotnet.generated-code":
        "Remove the marker from code that a person writes, so the analyzers check it, or keep it on code that a tool "
        "writes.",
    # Dependencies.
    "osv-scanner.vulnerable-dependency":
        "Upgrade the dependency to a version that fixes the advisory, as the message names.",
    "dependency-check.vulnerable-dependency":
        "Upgrade the dependency to a version that fixes the vulnerability, as the message names.",
    # Architecture.
    "archunit.layer-violation":
        "Move the use to a layer that the architecture allows, or call the lower layer through its interface.",
    "archunit.forbidden-dependency":
        "Remove the dependency that the architecture forbids, or move the code to a component that may use it.",
    "archunit.component-cycle":
        "Break the cycle: move the shared code to its own component, or reverse one use through an interface.",
    "jdeps.layer-violation":
        "Move the use to a layer that the architecture allows, or call the lower layer through its interface.",
    "jdeps.forbidden-dependency":
        "Remove the dependency that the architecture forbids, or move the code to a component that may use it.",
    "jdeps.component-cycle":
        "Break the cycle: move the shared code to its own component, or reverse one use through an interface.",
    # Cloud Run.
    "cloud-run.plain-secret":
        "Move the value to Secret Manager, and refer to it with valueFrom.secretKeyRef. Then rotate the secret.",
    "cloud-run.bootstrap-admin":
        "Remove the bootstrap admin variables once the master realm exists, and give admins their own accounts.",
    "cloud-run.default-service-account":
        "Give the service its own service account, with only the roles that it needs.",
    "cloud-run.image-not-pinned":
        "Name the image by its digest, such as image@sha256:..., so that each deploy runs the same image.",
    "cloud-run.public-without-invoker-check":
        "Enable the invoker IAM check again, or place the service behind IAP, unless it is public on purpose.",
    "cloud-run.single-instance":
        "Allow at least two instances, so that another instance serves requests when one fails.",
    "cloud-run.keycloak-start-dev":
        "Start Keycloak with start, not start-dev, and give it the settings of production.",
    "cloud-run.keycloak-hostname-not-strict":
        "Set Keycloak's hostname, or set hostname-strict to true.",
    "cloud-run.keycloak-debug-log":
        "Set the root log level to info, and give debug only to the categories that you need.",
    # Compose.
    "compose.dependency-cycle":
        "Remove one depends_on entry of the cycle, so that Compose can start the services in order.",
    "compose.duplicate-container-name":
        "Give each service its own container_name, or remove container_name.",
    "compose.duplicate-key":
        "Remove one of the two keys, and keep the value that the service needs.",
    "compose.invalid-value":
        "Give the value the type that Compose expects, as the message names.",
    "compose.undefined-config":
        "Define the config at the top level of the file, or correct its name.",
    "compose.undefined-network":
        "Define the network at the top level of the file, or correct its name.",
    "compose.undefined-secret":
        "Define the secret at the top level of the file, or correct its name.",
    "compose.undefined-service":
        "Correct the name in depends_on, or add the service that it names.",
    "compose.undefined-volume":
        "Define the volume at the top level of the file, or correct its name.",
    "compose.unknown-key":
        "Correct the key's spelling, or remove the key.",
    "compose.yaml-syntax":
        "Correct the YAML at the line that the message names.",
    "compose.invalid-project":
        "Correct the error that docker compose config reports for the project.",
    "compose.duplicate-published-port":
        "Publish each host port in only one service, or bind them to different addresses.",
    "compose.unset-variable":
        "Set the variable, or give it a default, such as ${TAG:-1.0}.",
    "compose.no-resource-limit":
        "Set mem_limit, cpus, and pids_limit, or deploy.resources.limits, for the service.",
    # Dependabot.
    "dependabot-coverage.unwatched-folder":
        "Add the folder to the directories of an update entry of its ecosystem.",
    "dependabot-coverage.unwatched-ecosystem":
        "Add an update entry for the ecosystem, with each folder that holds its manifests.",
    "dependabot-coverage.thinly-watched-ecosystem":
        "Add the unwatched folders to the ecosystem's entry, such as with a directories pattern.",
    # Templates.
    "freemarker.syntax-error":
        "Correct the template at the line and column that the message names, so that FreeMarker can parse it.",
    "velocity.syntax-error":
        "Correct the template at the line and column that the message names, so that Velocity can parse it.",
    "jinja.syntax-error":
        "Correct the template at the line that the message names, so that Jinja can compile it.",
    "jinja.unknown-filter":
        "Correct the filter's name. If the application adds the filter, list it in the setting template_filters.",
    "jinja.unknown-tag":
        "Correct the tag's name. If the application adds the tag, list it in the setting template_tags.",
    "jinja.unknown-test":
        "Correct the test's name. If the application adds the test, list it in the setting template_tests.",
    "nunjucks.syntax-error":
        "Correct the template at the line that the message names, so that Nunjucks can compile it.",
    "nunjucks.unknown-filter":
        "Correct the filter's name. If the application adds the filter, list it in the setting template_filters.",
    "nunjucks.unknown-tag":
        "Correct the tag's name. If the application adds the tag, list it in the setting template_tags.",
    "handlebars.syntax-error":
        "Correct the template at the line that the message names, so that Handlebars can compile it.",
    "ejs-lint.syntax-error":
        "Correct the template at the line that the message names, so that EJS can compile it.",
    "freemarker-template.unsanitized-no-esc":
        "Remove ?no_esc, or pass the value through a sanitizer just before ?no_esc.",
    "freemarker-template.escaping-off":
        "Remove the directive or the setting that disables escaping, and use the HTML output format.",
    "freemarker-template.dangerous-builtin":
        "Remove ?interpret, ?eval, ?new, or ?api, and give the template the values that it needs from code.",
    "freemarker-template.msg-default-never-used":
        "Remove the default, since msg() never gives null, or define the key in the message bundle.",
    "freemarker-template.unknown-message-key":
        "Define the key in the message bundle, or correct its name.",
    "freemarker-template.image-alt":
        'Give the image an alt attribute: a description, or alt="" for an image that only decorates.',
    "freemarker-template.form-label":
        "Give the field a label element, or an aria-label, that names it.",
    "velocity-template.evaluate-value":
        "Remove #evaluate, $render.eval, or $render.recurse on the value, and write the value as text.",
    "velocity-template.reflection":
        "Remove the use of $class or of Java reflection, and give the template the values that it needs from code.",
    "velocity-template.undefined-macro":
        "Define the macro in a template of the target, or correct its name.",
    "velocity-template.unescaped-reference":
        "Escape the value for HTML, such as with $esc.html().",
    "velocity-template.image-alt":
        'Give the image an alt attribute: a description, or alt="" for an image that only decorates.',
    "velocity-template.form-label":
        "Give the field a label element, or an aria-label, that names it.",
    # Java resources.
    "java-properties.malformed-unicode-escape":
        "Give each \\u escape four hex digits, so that Java can load the file.",
    "java-properties.duplicate-key":
        "Remove one of the two keys, and keep the value that applies.",
    "java-properties.messageformat-quote":
        "Write each single quote as two quotes, such as don''t, so that MessageFormat keeps it.",
    "java-properties.missing-translation":
        "Add the missing keys to the locale bundle, with their translations.",
    "java-properties.unknown-theme":
        "Correct the parent or the import of theme.properties, so that Keycloak can resolve it.",
    "java-services.duplicate-keycloak-id":
        "Give each factory of the SPI its own getId() value.",
    "java-services.keycloak-not-provided":
        "Give the dependency the provided scope, since the Keycloak server ships it.",
    "java-services.missing-provider-class":
        "Correct the class name in the services file, or add the class that it names.",
    "java-services.provider-not-subtype":
        "Make the class implement or extend the service, or remove its line from the services file.",
    "java-services.unloadable-provider":
        "Correct the line, so that it names a public class with a public constructor that takes no argument.",
    "java-services.unregistered-keycloak-factory":
        "Name the factory in the services file of its SPI, under META-INF/services.",
    "keycloak-version.behind":
        "Upgrade Keycloak to the latest release of a supported line.",
    "keycloak-version.provider-mismatch":
        "Build the provider against the Keycloak version that the base image runs.",
    "maven-build.build-extension":
        "Check that the build needs the extension, and pin it to a reviewed version.",
    "maven-build.checksums-ignored":
        "Set the repository's checksumPolicy to fail.",
    "maven-build.plain-http":
        "Use the https address of the repository, mirror, or download.",
    "maven-build.plugin-without-version":
        "Give the plugin a version in the pom or in pluginManagement.",
    "maven-build.tls-check-off":
        "Remove the property that disables the TLS certificate check.",
    "maven-build.unpinned-version":
        "Pin the artifact to one released version.",
    "maven-build.wrapper-without-checksum":
        "Add distributionSha256Sum to maven-wrapper.properties, with the checksum of the Maven release.",
    # Tests.
    "jacoco.coverage-below-minimum":
        "Add tests for the code that no test runs, until the coverage reaches the minimum.",
    "pit.no-coverage":
        "Add a test that runs the line and checks its result.",
    "pit.survived":
        "Add an assertion that fails when the line changes, as each mutant in the message shows.",
    "jazzer.crash":
        "Reproduce the crash with the input that ForePass stored, and fix the code so that it handles that input.",
    "jazzer.out-of-memory":
        "Reproduce the case with the input that ForePass stored, and limit what the code allocates for one input.",
    "jazzer.security-issue":
        "Reproduce the issue with the input that ForePass stored, and fix the unsafe call that the message names.",
    "jazzer.timeout":
        "Reproduce the case with the input that ForePass stored, and limit the work that the code does for one input.",
    # Other checks.
    "plpgsql_check.function-not-checked":
        "Create the trigger that uses the function, so that the check has its table. Drop a function that no table"
        " uses.",
    "plpgsql_check.schema-file-failed":
        "Correct the SQL at the line of the error, so that psql can apply the file to a new database.",
    "ruff.unsupported-syntax":
        "Rewrite the code for the Python version that the target declares, or raise that version.",
}


def address(finding: MergedFinding) -> str | None:
    """Returns the address of the documentation of a finding's representative rule, or None when ForePass knows none."""
    if finding.help_uri is not None:
        return finding.help_uri
    rule_id = finding.rule_id
    for pattern, scheme in _SCHEMES:
        match = pattern.fullmatch(rule_id)
        if match is not None:
            return scheme.format(match.group(1), lower=match.group(1).lower())
    match = _ERROR_PRONE.fullmatch(rule_id)
    if match is not None and match.group(1) not in _NO_ERROR_PRONE_PAGE:
        return f"https://errorprone.info/bugpattern/{match.group(1)}"
    return None


def remedy(finding: MergedFinding, quote: Callable[[str], str] = str) -> str:
    """Returns the fix for a finding's rule: its own, a secret's, its category's, or a pointer to its documentation.

    Args:
        finding: The finding whose rule needs a fix.
        quote: Formats the rule's identifier, which comes from a tool, such as a Markdown code span (#524).
    """
    if finding.rule_id in OWN_REMEDIES:
        return OWN_REMEDIES[finding.rule_id]
    if finding.rule_id.startswith("secret.") or set(finding.tools) & _SECRET_TOOLS:
        return SECRET_REMEDY
    if finding.category in CATEGORY_REMEDIES:
        return CATEGORY_REMEDIES[finding.category]
    tools = " and ".join(finding.tools)
    return (
        f"Apply the fix that {tools} gives for {quote(finding.rule_id)}, in its documentation and in each item's"
        " message."
    )
