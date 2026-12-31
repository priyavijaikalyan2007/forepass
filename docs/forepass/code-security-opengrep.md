<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 810ca808-3922-4c92-936c-de3a8fbf2244
Created: 2026
-->

<!-- AGENT: User documentation for the Opengrep static-analysis runner. -->

# Static analysis with Opengrep

Opengrep is the default static analyzer. It finds code-security patterns across
the tier-1 languages. ForePass runs it from a self-built image, because Opengrep
ships a signed binary and no official image. It runs offline, with a rule set
mounted read-only.

## Build the image first

```bash
./containers/opengrep/build.sh
```

The Dockerfile pins the base image by digest and the Opengrep binary by
checksum. See `containers/README.md`. If the image is not built, the runner
skips with a hint, and the run continues.

## The rule set

ForePass ships its rules in `rules/opengrep`:

- `forepass/`: ForePass-authored rules, under GPL, covering the tier-1
  languages and growing by measured noise. A rule whose ID starts with
  `forepass.logic.` covers a logic defect that a pinned tool misses, and its
  findings are in category 19. The first, `forepass.logic.csharp.orderby-discards-sort`,
  finds a second `OrderBy` that discards the first sort.
- `vendor/`: community rule packs under the MIT license, vendored with
  attribution. They cover generic patterns, Go, and Java.

The comprehensive packs for JavaScript, TypeScript, Python, and C# are under a
Commons Clause, which ForePass does not vendor. To use them, bring your own copy
under their terms. See `rules/opengrep/README.md` and issue #19.

Two ForePass rules for Python report the same call as a Bandit test. The
merged view counts such a call once and names both tools:

- `forepass.python.dangerous-eval`, with Bandit's B307, for an `eval` call.
- `forepass.python.subprocess-shell-true`, with Bandit's B602, for a
  `subprocess` call with `shell=True`.

Each pair are twins, so a suppression of either rule covers both.

`forepass.javascript.dangerous-eval` reports each `eval` call. ESLint's
`security/detect-eval-with-expression` reports only a call whose argument is
not a literal. The merged view counts a call that both report once. The two
rules are not twins, so a suppression of one leaves the other.

A ForePass rule can name its taxonomy row in its metadata, as
`forepass-row: T08-03`. The row gives the finding's category, and the report
keeps the row in the finding's `forepass/row` property.

## Java and Keycloak rules

Two ForePass rule files cover Java code and the extension points of Keycloak.
Each rule has a planted case and a safe case in a `.java` file beside it.
`opengrep test` checks them, and so do the image tests.

`forepass-java.yaml` holds the generic Java rules:

| Rule | Row | What it finds | The safe form |
|---|---|---|---|
| `forepass.java.redirect-built-by-concatenation` | T01-13 | A redirect to an address that the code joins from two values, with no check of the host in the method | Build the address with `URI` and check its host, such as with Keycloak's `RedirectUtils.verifyRedirectUri()` |
| `forepass.java.token-parsed-without-signature-check` | T01-30 | Code that reads a token's claims, in a class that never checks a signature | Call `TokenVerifier.verify()` with the realm's key, JJWT's `verifyWith()`, or java-jwt's `JWTVerifier.verify()` |
| `forepass.java.in-memory-replay-guard` | T16-10 | A set or map in a field, with a name such as `USED_TOKENS` or `usedNonces`, that remembers used values | Keep each value in a store that all instances share, such as Keycloak's `SingleUseObjectProvider` |
| `forepass.java.secret-in-log` | T09-01 | A log call that writes a token, a password, a client secret, or an email address | Log an identifier that is not secret, such as the user's ID |
| `forepass.java.outbound-call-without-timeout` | T08-03 | An HTTP client or an `HttpURLConnection` with no timeout | Set a connect timeout and a read timeout, or use Keycloak's `HttpClientProvider` |

`forepass-keycloak.yaml` holds the rules for Keycloak extensions:

| Rule | Row | What it finds | The safe form |
|---|---|---|---|
| `forepass.keycloak.realm-resource-without-caller-check` | T01-08 | A realm resource that serves its own endpoints, in a class that names no check of the caller | Call `new AppAuthManager.BearerTokenAuthenticator(session).authenticate()` and check the caller's roles |
| `forepass.keycloak.authenticator-clears-user` | T01-41 | A call of `clearUser()` on the flow context | Call `context.resetFlow()` and return from the execution |
| `forepass.keycloak.authenticator-sets-session-user` | T01-41 | An authenticator that sets the user of the authentication session directly | Call `context.setUser(user)` |
| `forepass.keycloak.mapper-copies-broker-credential` | T01-41 | A protocol mapper that reads an upstream token of the identity broker, in a class that does not refuse it | Map only the values that clients need, and refuse the broker's notes with `ProtocolMapperUtils.isRestrictedUserSessionNote()` |

Each rule reports a `warning`, with two exceptions. The token rule reports a
`note`, because a check in another class stays out of its view. The timeout
rule is in category 8, so it reports a `note` by default, as the Levels section
explains.

Two rules can report a line that another tool reports. The merged view counts
such a line once:

- The `clearUser()` rule, with javac's deprecation lint.
- The redirect rule, with Find Security Bugs' `UNVALIDATED_REDIRECT`.

A suppression of one rule does not cover the other.

Some facts behind the Keycloak rules come from Keycloak 26.8.3:

- `clearUser()` is deprecated in favor of `resetFlow()`. Commit `af9472e`, the
  fix for CVE-2026-114461 and CVE-2026-127227, made it reset the flow.
- `context.setUser()` refuses a disabled user and a service account's user. A
  direct `setAuthenticatedUser()` call skips both checks.
- CVE-2026-105302 let Keycloak's User Session Note mapper copy an upstream
  access token into a claim. Pull request 53559 fixed it.

Each rule reads one file, so a check in another file stays out of its view.
The realm resource rule reports only a provider whose `getResource()` returns
`this`. A provider that returns another class gives no finding, because that
class can hold the check. An endpoint that is public on purpose, such as a key
set, can carry a ForePass comment that says so.

## Rules for Java code that calls a model

`forepass-ai-java.yaml` holds the rules of category 3, AI-specific security,
for Java. They read four model libraries: LangChain4j, Spring AI, the OpenAI
Java SDK, and the Anthropic Java SDK. The model file rules also read DJL, ONNX
Runtime, and Weka. Each rule has a planted case and a safe case in
`forepass-ai-java.java`.

| Rule | Row | What it finds | The safe form |
|---|---|---|---|
| `forepass.ai.java.request-data-in-system-prompt` | T03-01 | Request data, such as a `@RequestParam` value, that reaches a system message, a prompt template's text, or the OpenAI SDK's instructions | Keep the system prompt fixed, and pass the request data in a separate user message |
| `forepass.ai.java.request-data-joined-with-instructions` | T03-01 | A prompt that joins fixed instructions and request data in one string or one template | Put the instructions in a system message, and the request data alone in a user message |
| `forepass.ai.java.parameter-in-system-prompt-template` | T03-01 | An AI service method whose parameter fills a variable of its `@SystemMessage` template | Pass user text through `@UserMessage`, and keep the template's variables to values that the code controls |
| `forepass.ai.java.model-output-in-dangerous-sink` | T03-03 | A model's reply that reaches SQL, a shell command, a script engine, or an HTML response | Pass the reply as a bound parameter, check it against a list of allowed values, or encode it for HTML |
| `forepass.ai.java.tool-argument-in-dangerous-call` | T03-04 | A tool whose argument, which the model chooses, reaches a shell, SQL text, a script engine, a file path, or an outbound address | Give the tool a fixed command or a query with bound parameters, check a path against one folder, or allow a list of hosts |
| `forepass.ai.java.secret-in-prompt` | T03-05 | A password, a key, a token, or a card number that reaches a prompt | Give the model an identifier or a masked value |
| `forepass.ai.java.secret-in-system-prompt` | T03-06 | A system prompt whose text looks like a secret, such as `password is ...` or an API key | Keep secrets out of the prompt, and enforce each rule in code |
| `forepass.ai.java.vector-search-without-tenant-filter` | T03-07 | A vector search with no filter on the tenant column, when most searches of the target filter on it. See [the tenant check](#the-tenant-check-of-vector-searches) | Add the filter on the tenant column, as the other searches do |
| `forepass.ai.java.model-call-without-token-limit` | T03-08 | A model client or request with no limit on the reply's tokens | Set `maxTokens`, `maxCompletionTokens`, or `maxOutputTokens`, and a limit for each user |
| `forepass.ai.java.model-from-unpinned-source` | T03-09 | A model or a tokenizer from a source that can change. Examples are an `http` address in DJL's `optModelUrls`, a Hugging Face Hub name with no revision, and a file on a branch. Spring AI's `TransformersEmbeddingModel` with its default model counts too | Download a fixed revision, check its SHA-256, and load the file by its path |
| `forepass.ai.java.model-in-unsafe-format` | T03-09 | A model that Java serialization reads: Weka's `SerializationHelper.read`, or an `ObjectInputStream` whose result the code casts to a model type | Load a format that holds data only, such as ONNX or protobuf, or set an `ObjectInputFilter` that allows only the model's classes |
| `forepass.ai.java.model-loaded-from-request-without-size-limit` | T03-10 | A file, an address, or bytes from a request that reach a model or embedding loader. The method checks no size | Check the size first, and allow only the models that the code names |

The joined-instructions rule, the template rule, the token rule, and the size
rule report a `note`. The others report a `warning`.

Request data is a parameter with an annotation such as `@RequestParam`,
`@RequestBody`, or `@QueryParam`, or a value that `HttpServletRequest` returns.
The text of a LangChain4j retrieval `Query` counts too.
The rules also read the lambda forms of Spring AI, such as
`.system(s -> s.text(...).param("role", role))`, and a streamed reply, such as
LangChain4j's `onPartialResponse(text -> ...)`.

The taint rules follow a value from where it enters to where it is used.
They follow it across methods, and across files. For example, a controller can
pass a `@RequestBody` value to a service in another file, which puts it in a
system message. A chain of more than three calls stays out of their view.

Some things stay out of the rules' view:

- An AI service of LangChain4j is an interface that your code declares, so its
  methods have your own names. The reply rule reads a service that
  `AiServices.create()` or `AiServices.builder()` creates in the same file. A
  service that Spring injects is out of its view.
- The template rule names each AI service method whose parameter fills its
  system prompt. Which value a caller passes is out of its view.
- LangChain4j's Anthropic model has a default limit of 1024 tokens, and the
  Anthropic SDK requires `maxTokens`. So the token rule reads neither.
- Spring AI usually takes its token limit from application properties, such as
  `spring.ai.openai.chat.options.max-tokens`. The token rule does not read
  Spring AI.
- A limit for each user, such as a rate limit, is out of the token rule's view.
- The tool rule reads LangChain4j's and Spring AI's `@Tool` methods, Spring
  AI's `@McpTool` methods, LangChain4j's `ToolExecutor`, and Spring AI's
  `FunctionToolCallback` with a lambda. Whether a task needs the call is out of
  its view, so it names each such call. The body of an HTTP reply stops the
  rule, since the server chose it, and not the model.
- The model file rules read the code. A model address in application
  properties, such as Spring AI's
  `spring.ai.embedding.transformer.onnx.modelUri`, is out of their view.
- DJL checks the SHA-1 of a file when the artifact's metadata lists one. A
  `djl://` address names an artifact of DJL's own model zoo, so the rule does
  not report it. A plain `http` or `https` address has no such hash.
- The size rule cannot read a limit that a server sets for each upload, such as
  `spring.servlet.multipart.max-file-size`. So it reports a `note`. None of the
  loaders that it reads has an option that limits the size of what it loads.
  No public code that ForePass ran it on loads a model from a request, so it
  has been checked only on its planted cases.
- Tribuo 5.0 reads its models with protobuf, and Smile's own reader allows
  only its own classes. So the format rule reads neither. A Smile model that your code
  reads with a plain `ObjectInputStream` is in view.
- Find Security Bugs reports each `ObjectInputStream` read too, in category 1.
  Both findings stay, as with the reply rule.
- In the cross-file mode, Opengrep 2.2.0 does not read a lambda in a field's
  initializer. A tool or a callback that a field holds is out of the rules'
  view. One that a method builds is in view.

The reply rule and Find Security Bugs can both report one SQL or command line.
Both findings stay, since each names a different row: the reply rule in
category 3, and the injection rule in category 1.

### The tenant check of vector searches

A tenant filter is right or wrong only beside the other searches of the
target. For example, nine searches filter on `tenant_id`, and one does not. That
one search can return the documents of every tenant. So this check compares
the searches, and it runs only when you name the tenant column:

```toml
[tenancy]
model = "column"
column = "tenant_id"
```

Without the section, the check does not run, and the run's note says how many
vector searches ForePass found. The models `schema`, `database`, and `none`
need no filter in each search, so the check does not run for them either.

Two rules of the pack collect the searches. They read LangChain4j's
`EmbeddingSearchRequest` and `EmbeddingStoreContentRetriever`. They read Spring
AI's `SearchRequest`, `similaritySearch`, `VectorStoreDocumentRetriever`, and
`QuestionAnswerAdvisor`, and each filter that a call passes at run time. Their
results stay out of the report. ForePass then sorts each search by its filter:

| The search | How the check counts it |
|---|---|
| Its filter names the tenant column | Filtered |
| Its filter is a literal expression, or a variable that the file defines once, and does not name the column | Without the filter |
| It sets no filter | Without the filter |
| Its filter is out of view, such as a helper call, a parameter, a field, or a variable that the file defines more than once | Out of view. Never a finding |

When the filtered searches are more than half of the searches in view, each
search without the filter is a finding, at the level `warning`. Otherwise the
note gives the counts, and the check names no search. To change the share, set
`outlier_share`, a number from 0 up to 1, in `[tenancy]`. For example, with
`outlier_share = 0`, one filtered search is enough.

The group is the whole target, with its tests and examples. So ten bare
searches in tests can outnumber six filtered searches in the code that runs,
and the check then names no outlier. Exclude the test folders, or set a lower
`outlier_share`, in that case.

A search counts only in a file that imports LangChain4j or Spring AI, so a
`SearchRequest` of another library is out of view. Each form that the
collectors read has a planted case in `forepass-ai-java.java`. To hide one finding, put
`// nosemgrep: forepass.ai.java.vector-search-without-tenant-filter` on the
line of the search or the line before it.

## Run it

```bash
forepass code <FOLDER>
```

Opengrep is part of the code track. A finding's rule is the rule identifier,
such as `forepass.python.dangerous-eval`. Suppress a noisy rule in
`forepass.toml`, the same way as any runner.

The note also names what Opengrep could not read:

- A rule file that did not load. Its rules did not run.
- A file that Opengrep could not fully parse. It skipped the part that it could
  not parse, so a finding there can be missing. For example, Opengrep 2.2.0
  does not parse a statement before `super(...)`, which Java 25 allows.

## What it scans

Opengrep has its own ignore list, which skips test folders and scans build
output, and it reads a target's `.semgrepignore` file. ForePass disables both
and passes its own default exclusions, so Opengrep scans the same files as the
other tools, test folders included. To exclude a path, use a
`.forepassignore` file, `exclude_paths`, or `.gitignore`, as the
[configuration page](configuration.md) describes.

## Levels

A finding takes the severity of its rule. A rule of severity `ERROR` gives an
`error`, which fails the run when the finding is new.

By default, ForePass reports a rule in the maintainability category (6) or the performance and resource category (8) as a `note`. This applies whatever its severity, so the rule never fails a run. The Go pack marks most rules as `ERROR`, including the deprecated calls.
The .NET runner applies the same policy. The setting `note_categories` can
keep the rule's severity for either category, as
[Configuration](configuration.md) explains.

## Suppression comments

The setting `inline_suppressions` decides whether this tool honors its own
suppression comment, `nosemgrep`. The default honors it, and the modes
`forepass` and `never` ignore it. In every mode, each comment is a finding of
rule `forepass.suppression-comment`. The [configuration page](configuration.md)
describes the modes.
