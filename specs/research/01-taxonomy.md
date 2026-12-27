<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 9e55b5a2-284e-48d5-adb0-293e50792918
Created: 2026
-->

<!-- AGENT: Research step 1 output. Assigns each known issue and each guide rule to a category, a detection method, and a level. Step 3 (tool survey) and step 8 (coverage matrix) reference the identifiers in this file. Do not renumber identifiers. -->

# ForePass research step 1: taxonomy

- Status: Draft 3, accepted on 9 December 2026
- Date: 8 December 2026
- Research step: 1 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Design brief: Draft 3, with the decisions of 10 November 2026
- Guide version: the copy of `instructions/` at forepass commit `8147e30`
- Next step: research step 2, `02-languages.md`

## Changes from Draft 2

Draft 3 applies the user's answers to Q1 to Q8 and rules A1 to A7. It also applies decisions HD1 to HD12 on the check against local repository histories. The sections "Answers to Q1 to Q8" and "Check against local repository histories" record them.

| # | Change | Section |
|---|---|---|
| 1 | Each check is a universal check or a taste check. Universal checks are on by default. Taste checks are off by default | Universal and taste checks, Guide rules |
| 2 | Each guide-rule table has a new column, "Set" | Guide rules |
| 3 | Category 17, "Data integrity", and category 18, "Accessibility" | Known issues by category |
| 4 | Five rows moved to category 17. They keep their identifiers | Categories 4, 5, 16, and 17 |
| 5 | 18 new known issues in categories 1 to 16, 10 in category 17, and 7 in category 18 | Known issues by category |
| 6 | Four new methods: mutation test, database consistency query, change analysis, and regenerate and compare | Methods and levels |
| 7 | The live profiles are `read-only` and `read-write`. Discovery and mutation testing are separate runs | Identifiers and fields, categories 10 and 13 |
| 8 | The answers to Q2 and Q3 set the defaults and the narrower readings of seven guide rules | Rule settings, guide-rule tables |
| 9 | T01-33 also covers a permission that a check requires but no file defines (HD6) | Category 1 |

## Changes from Draft 1

Draft 2 answers the twelve comments that the user made on Draft 1. The user also made four decisions about those comments. The section "Decisions on Draft 1" records them.

| # | Change | Section |
|---|---|---|
| 1 | Advisory lookup also finds components from file contents, not only from manifests | Methods and levels, category 2 |
| 2 | Clone detection also finds functions that share a structure and differ in one operation | Methods and levels, category 6 |
| 3 | New backend issues for file handling, document parsing, injection, tokens, and reflection | Category 1 |
| 4 | Secret scanners named as candidates. The secret check covers configuration files and git history | Category 1 |
| 5 | Quantum-vulnerable cryptography is reported as an inventory | Categories 1, 13, and 14 |
| 6 | Data, models, and files loaded without a size limit | Categories 3 and 8 |
| 7 | PMD CPD added as a clone detection candidate for languages other than JavaScript | Category 6 |
| 8 | A role or permission that the service declares but does not enforce | Categories 1 and 13, cross-track issues |
| 9 | New issues for deletion, audit logs, concurrent edits, caching, case handling, and locks | Categories 4, 8, 9, and 11 |
| 10 | New category 16 for resilience and cloud design patterns | Category 16 |
| 11 | Style and threshold rules are settings, with the template values as defaults | Guide rules |
| 12 | ForePass writes GCP checks that Prowler lacks, from the CIS GCP benchmark | Category 14 |

## Summary

This document is the output of research step 1. It assigns each known issue to one of 19 categories, and to a detection method and a level. The brief defines 15 categories. The user added categories 16, 17, and 18 on 8 December 2026, and category 19 on 16 December 2026. The document also sorts the rules in the instructions template into rules that a tool can check and rules that a tool cannot check.

The taxonomy contains 235 known issues in 19 categories, 7 cross-track issues, and 4 kinds of proposal. It also sorts 212 guide rules. A tool can check 124 of them, and it can check 73 in part. A tool cannot check the other 15. Of the 212 guide rules, 59 are universal and 153 are taste.

Each check is a universal check or a taste check. Universal checks cover security, correctness, and data handling, and they are on by default. Taste checks cover style, naming, comments, markers, limits, and test conventions. They are off by default, and the target configuration turns them on.

Three results matter most for the next steps:

1. The outlier check appears in 30 known issues and in many guide rules. Nineteen of these issues need a custom analyzer (level L3) and the knowledge layer of decision O3. For the other 11, an Opengrep rule or a cloud query can find a first set of candidates. This result confirms the statement in the brief that the outlier check is the main original value of ForePass.
2. Most checkable guide rules need a new rule for an existing tool (level L2), not a custom analyzer. Opengrep, Spectral or vacuum, and a prose linter carry most of that work.
3. The template's own tools check less than the guides require. `scripts/metrics/` measures complexity but reports no violation of any limit. Its limits also differ from the guides. The section "Gaps found in the guides" lists these differences.

The user answered all questions on Draft 2 and accepted Draft 3 on 9 December 2026. Research step 2 can start.

## How to review this document

Review the document in this order:

1. Read the section "Universal and taste checks". Check the sort of each guide rule into "Universal" and "Taste". The sort depends on the user's taste, so it is the main review item of Draft 3.
2. Check the 13 new rows that the user accepted without a discussion of each one. Their "Tools" column contains the word "Review". The section "Decisions on the history check" states their proposed generic signals.
3. Check the five rows that moved to category 17. They keep their old identifiers, so that a reference to an identifier stays valid.
4. Read categories 17 and 18. Check that each method fits its issue.
5. Check one reading by the agent. The user called discovery and mutation testing categories. Draft 3 treats them as separate runs, in the column "Track". Their issues stay in categories 10 and 13.
6. Note three points that stay open for Draft 4 of the brief and for later steps:
   - Whether ForePass reads a target's `PROJECT_PROFILE.md`. Step 2 settled it on 9 December 2026: ForePass does not read it.
   - Whether a universal guide rule that names a known issue is a second finding, or the same check under two identifiers. One SQL line can match T01-01, G-SEC-19, and G-SQL-16. Research step 3 and the normalizer design decide.
   - How ForePass detects a web front end, which turns on category 18 by default (HD12). Research step 2 decides, with the detection of languages and files.

The column "Tools" names candidates only. Research step 3 scores and selects the tools. This document does not.

## Scope and sources

This step read these guides in the copy of `instructions/` at forepass commit `8147e30`:

- Shared construction guides: `CODING_STYLE.md`, `COMMENTING.md`, `MARKERS.md`, `COPYRIGHT_HEADER.md`, `CODE_COMPLETE.checklist.md`, `PRAGMATIC_PROGRAMMER.checklist.md`
- Shared topic guides: `LOGGING.md`, `LITERATE_ERRORS.md`, `TESTING.md`, `SECURITY_GUIDELINES.md`, `SECRET_HANDLING.md`, `AIML_SECURITY.md`, `PERSISTENCE.md`, `DOCUMENTATION.md`, `LANGUAGE.md`, `REPO.md`, `WORKFLOW.md`
- Target guides: `backend/BACKEND.md`, `backend/API_GUIDELINES.md`, `tools/TOOLS.md`
- Tier 1 language guides: `csharp/CSHARP.md`, `typescript/TYPESCRIPT.md`, `javascript/JAVASCRIPT.md`, `python/PYTHON.md`, `sql/SQL.md`
- The checklists only: `ACCESS_CONTROL.md` and `DELETION.md`

The language guides contain long sections of code examples, such as the design patterns. This step read the rule text and the section headings, and it did not read each code example. For `TESTING.md`, `AIML_SECURITY.md`, `PERFORMANCE.md`, and `DOCUMENTATION.md`, this step read the headings, the list items, and the lines with words such as "must" or "do not". It then read selected sections in full. A rule written as a plain statement in other parts of these four guides can be missing from the tables. The section "Not covered" lists the guides that this step did not read.

The step also read the code of `scripts/metrics/` and `scripts/repo_index_lib.py`, to learn what the template's tools check now.

## Identifiers and fields

Each known issue has an identifier of the form `T<category>-<number>`, such as `T01-08`. Each guide rule has an identifier of the form `G-<group>-<number>`, such as `G-STY-08`. A cross-track issue starts with `X-`, and a proposal starts with `P-`. Research step 8 uses these identifiers in the coverage matrix. Do not renumber an identifier. Add a new identifier at the end of its table.

The prefix of an identifier records where the issue was first filed. The table that lists the issue records its current category. For example, T04-07 moved to category 17 and keeps its identifier.

The column "Reference" gives a Common Weakness Enumeration (CWE) identifier where one fits. For category 3, it gives the identifier from the OWASP Top 10 for Large Language Model Applications, 2025 edition. For some API issues, it gives the identifier from the OWASP API Security Top 10, 2023 edition.

The column "Track" states where the check runs:

| Value | Meaning |
|---|---|
| Code | The code track. "Code (runtime)" needs a target that can start. "Code (copy)" runs commands in a copy of the target, outside the target |
| Live | The live track with the profile `read-only` |
| Live, read-write | The live track with the profile `read-write`. The target configuration must permit this profile for the environment |
| Cloud | The cloud track |
| Live, with database access | The live track with read-only credentials for a staging or copy database |
| Discovery run | A separate run, off by default. It queries public sources about the domains that the target configuration lists |
| Mutation run | A separate run in a copy of the target, outside the target. The expected use is one scheduled CI run each week |

## Methods and levels

The brief defines 14 detection methods in the section "Detection methods". This taxonomy uses all 14. It also needs nine methods that the brief does not define. The user accepted the first five on 8 December 2026 (Q1). Draft 3 adds the other four:

| Method | What it does | Example |
|---|---|---|
| Metric threshold | Measures a number and compares it with a limit | A method with more than 30 lines |
| File presence check | Confirms that a required file, header, or field exists | A source file without an SPDX header |
| Prose lint | Checks natural-language text against writing rules | A semicolon in a document |
| Advisory lookup | Identifies the components in the target and compares their versions with an advisory database | A package version with a known vulnerability |
| Clone detection | Finds repeated code, including code with small changes and code with a shared structure | Two functions that differ only in names |
| Mutation test | Makes small changes to the code in a copy, runs the tests, and reports each change that no test detects | A test that stays green after its guard is deleted |
| Database consistency query | Runs read-only queries from the target configuration against a staging or copy database | Three tables that disagree about whether a resource is deleted |
| Change analysis | Compares the files in a range of commits | A commit that edits an applied migration |
| Regenerate and compare | Runs the target's generator in a copy and compares the output with the committed file | A generated file that lost its exports |

Advisory lookup needs two inputs. The first input is the list of components in the manifests and lock files. The second input is the list of components that only the file contents show. Examples of the second kind are a dependency that a package bundles inside itself, and a minified copy of a library in a `dist/` folder. A shaded Java archive and a vendored folder are other examples. A lookup that reads only the manifests misses these components. The user observed that this case is common in the npm ecosystem.

Clone detection has three levels of difficulty. Token-based tools find exact copies, copies with renamed identifiers, and copies with a few changed lines. They do not find two functions that share a structure but differ in one operation. An example is a set of functions such as `Mean`, `Min`, and `Max`. Each function repeats one loop, and the functions differ only in the operation inside the loop. This case needs a comparison of syntax trees that finds the shared structure and its "holes". When each hole is one expression, one function with a function parameter can replace the set. A tool can find the candidates, but a person must judge whether the change makes the code clearer. Issue T06-08 records this case.

The brief could treat some of these as kinds of pattern match. A separate name is clearer, because each one needs a different kind of tool. Research step 3 decides whether change analysis and regenerate-and-compare need their own tools or fit inside other methods.

The column "Level" uses the three levels in the brief, section "Custom analyzers", and one more value:

| Level | Meaning |
|---|---|
| L1 | An existing tool with its standard rules detects the issue |
| L2 | A new rule for an existing tool detects the issue, such as an Opengrep rule or a Spectral rule |
| L3 | Only a custom analyzer or a custom ForePass component detects the issue |
| P | ForePass reports a proposal. The coding agent must write a test in the target, and ForePass then runs it |

A level in this document is a first estimate. Research step 3 confirms each L1 entry, because a tool can lack the rule that this document expects. Research step 8 confirms the final level for each gap.

The column "Check" in the guide-rule tables uses three values:

| Value | Meaning |
|---|---|
| Yes | A tool can decide pass or fail from the files, the live service, or the cloud settings |
| Partly | A tool can find candidates or one measurable part. A person or a model must judge the rest |
| No | Only a person or a model can judge the rule |

## Known issues by category

Each table lists the known issues in one category. The column "Tools" names the candidates from the brief. Where the brief names no candidate, the entry reads "Step 3", and research step 3 must find one. This document does not score or select tools.

### Category 1: code security

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T01-01 | SQL injection: untrusted input reaches a query string | CWE-89 | Data-flow analysis | L1 | Code | Opengrep. Find Security Bugs' `SQL_INJECTION_*` for Java |
| T01-02 | HTML injection: untrusted input reaches `innerHTML` or an equivalent sink | CWE-79 | Data-flow analysis, pattern match | L1 | Code | Opengrep, eslint-plugin-no-unsanitized. The FreeMarker template check, for `?no_esc` without a sanitizer and escaping disabled. The Velocity template check, for an unescaped reference in an HTML template that the user names. Find Security Bugs' `XSS_*` for Java |
| T01-03 | Command injection: untrusted input reaches a shell or process call | CWE-78 | Data-flow analysis | L1 | Code | Opengrep, Bandit. actionlint for untrusted input in a GitHub Actions `run:` step. Find Security Bugs' `COMMAND_INJECTION` for Java |
| T01-04 | Path traversal: untrusted input selects a file path | CWE-22 | Data-flow analysis | L1 | Code | Opengrep. Find Security Bugs' `PATH_TRAVERSAL_IN` and `PATH_TRAVERSAL_OUT` for Java. Find Security Bugs' `WEAK_FILENAMEUTILS` for a file name with a null byte |
| T01-05 | Server-side request forgery: untrusted input selects an outbound URL | CWE-918 | Data-flow analysis | L1 | Code | Opengrep. Find Security Bugs' `URLCONNECTION_SSRF_FD` for Java |
| T01-06 | Unsafe deserialization, such as `BinaryFormatter`, `pickle`, or `yaml.load` | CWE-502 | Pattern match | L1 | Code | Opengrep, Bandit, Roslyn security analyzers. Find Security Bugs' `OBJECT_DESERIALIZATION` and `JACKSON_UNSAFE_DESERIALIZATION` for Java. Error Prone's `BanJNDI` for Java |
| T01-07 | Secret in source code, in git history, or in a committed configuration file. Examples are `appsettings*.json`, `.env`, a connection string, a Kubernetes manifest, and a `*.tfvars` file | CWE-798 | Pattern match | L1 | Code | gitleaks, TruffleHog, detect-secrets, git-secrets (AWS Labs). GitHub secret scanning alerts by finding import. The Cloud Run check for a plain variable whose name says it holds a secret. PMD's `HardCodedCryptoKey` for Java. Find Security Bugs' `HARD_CODE_PASSWORD` and `HARD_CODE_KEY` for Java |
| T01-08 | Endpoint without the authorization attribute that its sibling endpoints have | CWE-862 | Outlier check | L3 | Code | Custom, with the knowledge layer (O3). ForePass's Opengrep rule `forepass.keycloak.realm-resource-without-caller-check` for a Keycloak realm resource |
| T01-09 | Data query without the tenant filter that sibling queries have | CWE-639 | Outlier check | L3 | Code | Custom, with the knowledge layer (O3) |
| T01-10 | Weak cryptography: MD5 or SHA-1 for passwords, ECB mode, or a fixed initialization vector | CWE-327, CWE-328 | Pattern match | L1 | Code | Opengrep, Bandit, Roslyn security analyzers. PMD's `InsecureCryptoIv` for Java. Find Security Bugs' `WEAK_MESSAGE_DIGEST_*`, `ECB_MODE`, and `STATIC_IV` for Java |
| T01-11 | Predictable random numbers used for tokens or keys | CWE-338 | Pattern match | L1 | Code | Opengrep, Bandit. Find Security Bugs' `PREDICTABLE_RANDOM` for Java |
| T01-12 | XML parser that resolves external entities | CWE-611 | Pattern match | L1 | Code | Opengrep, Roslyn security analyzers. Find Security Bugs' `XXE_*` for Java |
| T01-13 | Open redirect: untrusted input selects a redirect target | CWE-601 | Data-flow analysis | L1 | Code | Opengrep. Find Security Bugs' `UNVALIDATED_REDIRECT` for Java. ForePass's Opengrep rule `forepass.java.redirect-built-by-concatenation` for Java |
| T01-14 | State-changing endpoint without the cross-site request forgery protection that its siblings have | CWE-352 | Outlier check, pattern match | L2 | Code | Opengrep rule. Find Security Bugs' `SPRING_CSRF_PROTECTION_DISABLED` for Java |
| T01-15 | TLS certificate validation disabled | CWE-295 | Pattern match | L1 | Code | Opengrep, Bandit. Find Security Bugs' `WEAK_TRUST_MANAGER` and `WEAK_HOSTNAME_VERIFIER` for Java |
| T01-16 | Request model bound directly to a stored entity, which permits over-posting | CWE-915 | Pattern match | L2 | Code | Opengrep rule. Find Security Bugs' `ENTITY_MASS_ASSIGNMENT` for Java |
| T01-17 | Dynamic code execution, such as `eval` or `new Function`, on untrusted input | CWE-95 | Data-flow analysis | L1 | Code | Opengrep, Bandit. Find Security Bugs' `SPEL_INJECTION`, `EL_INJECTION`, and `SCRIPT_ENGINE_INJECTION` for Java |
| T01-18 | Regular expression with catastrophic backtracking | CWE-1333 | Pattern match, fuzz test | L1 | Code | Step 3. Find Security Bugs' `REDOS` for Java |
| T01-19 | Session cookie without the `Secure`, `HttpOnly`, or `SameSite` attribute | CWE-614, CWE-1004 | Pattern match | L1 | Code | Opengrep. Live form: T13-11. Find Security Bugs' `INSECURE_COOKIE` and `HTTPONLY_COOKIE` for Java |
| T01-20 | Prototype pollution: untrusted object keys such as `__proto__` reach a merge or an assignment | CWE-1321 | Data-flow analysis | L1 | Code | Opengrep |
| T01-21 | Archive extracted without limits on total size, compression ratio, or entry count (a "zip bomb") | CWE-409 | Pattern match | L2 | Code | Opengrep rule |
| T01-22 | Archive entry whose path leaves the target folder (a "zip slip") | CWE-22 | Data-flow analysis | L1 | Code | Opengrep |
| T01-23 | XML parser without a limit on entity expansion | CWE-776 | Pattern match | L1 | Code | Opengrep, Bandit |
| T01-24 | Image decoded without a limit on its pixel dimensions | CWE-770 | Pattern match | L2 | Code | Opengrep rule |
| T01-25 | File upload checked only by its name or its declared content type, or stored where the server can run it | CWE-434 | Pattern match, outlier check | L2 | Code | Opengrep rule |
| T01-26 | Uploaded document processed with active content turned on: Office macros, PDF scripts, or an unrestricted ImageMagick or Ghostscript policy | CWE-94 | Pattern match, configuration query | L2 | Code | Opengrep rule. Step 3 for converter policies |
| T01-27 | Template injection: untrusted input becomes part of a server-side template | CWE-1336 | Data-flow analysis | L1 | Code | Opengrep. The FreeMarker template check, for `?interpret`, `?eval`, `?new`, and `?api`. The Velocity template check, for `#evaluate` or `$render.eval` on a value, and for reflection. Find Security Bugs' `TEMPLATE_INJECTION_*` for Java code that builds a template |
| T01-28 | LDAP or NoSQL query injection | CWE-90, CWE-943 | Data-flow analysis | L1 | Code | Opengrep. Find Security Bugs' `LDAP_INJECTION` for Java |
| T01-29 | Log injection: untrusted input with line breaks reaches a log | CWE-117 | Data-flow analysis | L2 | Code | Opengrep rule. Find Security Bugs' `CRLF_INJECTION_LOGS` for Java |
| T01-30 | Token validation that accepts the `none` algorithm, or skips the signature, issuer, audience, or expiry check | CWE-347 | Pattern match | L2 | Code | Opengrep rule. Find Security Bugs' `SAML_IGNORE_COMMENTS` for Java. ForePass's Opengrep rule `forepass.java.token-parsed-without-signature-check` for Java |
| T01-31 | Secret or token compared with an operation that is not constant-time | CWE-208 | Pattern match | L2 | Code | Opengrep rule. Find Security Bugs' `UNSAFE_HASH_EQUALS` for Java |
| T01-32 | Type or method selected by reflection from untrusted input | CWE-470 | Data-flow analysis | L2 | Code | Opengrep rule |
| T01-33 | Role or permission that the code declares but never checks, or a check that always succeeds. Also a permission that a check requires but no seed, migration, or configuration defines | CWE-285 | Specification comparison, outlier check | L3 | Code | Custom. The last case is from H-06 |
| T01-34 | Quantum-vulnerable public-key algorithm, such as RSA, ECDSA, or ECDH, in the code. Reported as an inventory, not as a defect | CWE-327 | Pattern match | L2 | Code | Opengrep rule. Step 3 for a cryptographic bill of materials tool |
| T01-35 | Message handler that uses the event data before it checks the sender's origin, or a message posted to any origin | CWE-346 | Pattern match | L1 | Code | Opengrep. Review. From H-01 |
| T01-36 | Read path that skips a policy step that most sibling read paths apply, such as a deny rule | CWE-863 | Outlier check | L3 | Code | Custom. From H-05 |
| T01-37 | Injection into another interpreter or format. Untrusted input reaches an XPath query, an HTTP header or cookie, a mail header, a format string, or an XML string | CWE-643, CWE-113, CWE-93, CWE-134, CWE-91, CWE-235, CWE-15 | Data-flow analysis | L1 | Code | Find Security Bugs' `XPATH_INJECTION`, `HTTP_RESPONSE_SPLITTING`, and `SMTP_HEADER_INJECTION` for Java. Added on 21 December 2026 |
| T01-38 | Network connection in code without TLS, or with a weak TLS setting. Examples are a plain socket, a weak SSL context, and an HTTP client that cannot use TLS 1.2 | CWE-319, CWE-326 | Pattern match | L1 | Code | Find Security Bugs' `UNENCRYPTED_SOCKET` and `SSL_CONTEXT` for Java. Added on 21 December 2026 |
| T01-39 | File, component, or permission grant broader than the code needs. Examples are a world-writable file, a broadcast that any app can receive, and a web view that exposes code to scripts | CWE-732, CWE-276, CWE-749 | Pattern match | L1 | Code | Find Security Bugs' `OVERLY_PERMISSIVE_FILE_PERMISSION` and its Android patterns for Java. Added on 21 December 2026 |
| T01-40 | Entry point or untrusted input source that the code reads, such as a web endpoint or a request header. A finding marks a place to review, not a defect | CWE-20, CWE-807 | Pattern match | L1 | Code | Find Security Bugs' `SERVLET_PARAMETER` and `JAXRS_ENDPOINT` for Java. Added on 21 December 2026 |
| T01-41 | Code security defect that no other row holds. Examples are an anonymous directory bind, untrusted data stored in a session, and sensitive data in a cookie | CWE-501, CWE-315, CWE-539 | Pattern match | L1 | Code | Find Security Bugs' `LDAP_ANONYMOUS` and `TRUST_BOUNDARY_VIOLATION` for Java. Added on 21 December 2026. Error Prone's `UnicodeDirectionalityCharacters` for Java. ForePass's Opengrep rules `forepass.keycloak.authenticator-clears-user`, `forepass.keycloak.authenticator-sets-session-user`, and `forepass.keycloak.mapper-copies-broker-credential` for Keycloak extensions. Infer's `TAINT_ERROR` for Java, when the target's `.inferconfig` names taint sources and sinks (#459) |

### Category 2: supply chain and system security

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T02-01 | Dependency with a known vulnerability | CWE-1395 | Advisory lookup, finding import | L1 | Code | osv-scanner, Dependabot alerts, Syft |
| T02-02 | Dependency without a lock file, or with a version range instead of an exact version | CWE-829 | File presence check, pattern match | L2 | Code | Step 3. The Maven build check, for a version range, `LATEST`, `RELEASE`, or an outside `-SNAPSHOT`, and a plugin without a version |
| T02-03 | Container base image with known vulnerabilities | CWE-1395 | Advisory lookup | L1 | Code | Step 3 |
| T02-04 | Container image reference by a moving tag, such as `latest`, instead of a digest | CWE-829 | Pattern match | L1 | Code | Checkov. hadolint DL3006 and DL3007 for Dockerfiles. dclint `service-image-require-explicit-tag` for Compose files. The Cloud Run check for Cloud Run service files |
| T02-05 | Container that runs as the root user | CWE-250 | Pattern match | L1 | Code | Checkov. hadolint DL3002 and DL3004 for Dockerfiles |
| T02-06 | Secret in a Dockerfile, a build argument, or an image layer | CWE-798 | Pattern match | L1 | Code | Checkov. Step 3 for image layers. hadolint DL3064 for `ARG` and `ENV` |
| T02-07 | Unsafe setting in infrastructure-as-code, such as a public bucket in Terraform | CWE-284 | Configuration query | L1 | Code | Checkov |
| T02-08 | CI workflow risk: an action pinned by tag, not by commit, or a token with excess permission | CWE-829 | Pattern match | L1 | Code | Step 3 |
| T02-09 | Debug mode or developer settings turned on in a production configuration file | CWE-489 | Pattern match | L2 | Code | Opengrep rule |
| T02-10 | Cross-origin resource sharing (CORS) setting that allows any origin with credentials | CWE-942 | Pattern match | L1 | Code | Opengrep. Find Security Bugs' `PERMISSIVE_CORS` for Java. Live form: T13-04 |
| T02-11 | New dependency with a name close to a popular package, or with no history | CWE-1357 | Advisory lookup | L2 | Code | Step 3. Partly checkable |
| T02-12 | Third-party component that the target contains but no manifest declares, such as a bundled package, a minified copy, a shaded archive, or a vendored folder | CWE-1395 | Advisory lookup | L2 | Code | Syft, retire.js. Step 3 |
| T02-13 | Third-party resource fetched without an exact version or an integrity hash. Examples are a CDN script, `curl` piped to a shell, and `ADD` with a URL | CWE-829, CWE-353 | Pattern match | L1 | Code | Opengrep rule. From H-02. hadolint for an unpinned install in a Dockerfile. The Maven build check, for a repository that ignores checksums and a Maven wrapper with no checksum |
| T02-14 | Dependency whose license the target configuration does not allow, or a dependency missing from the target's notices file. Without a license list, an informational inventory | None | Advisory lookup, file presence check | L2 | Code | Syft, ScanCode. From H-03 |
| T02-15 | Shell script defect that is not a logic defect: a syntax error, an unquoted expansion that splits or globs, a command that can run on an empty path, such as `rm -rf "$dir/"*`, a `cd` with no check, or a construct that the script's shell does not support | None | Pattern match | L1 | Code | ShellCheck. Added on 17 December 2026 |
| T02-16 | Dockerfile defect that is not a logic defect and that no other row holds: a Dockerfile that does not parse, `CMD` in shell form, `apt` in place of `apt-get`, `ADD` where `COPY` serves, a package cache left in the image, or a label in the wrong format | None | Pattern match | L1 | Code | hadolint. Added on 17 December 2026 |
| T02-17 | Container setting in a Compose file that weakens isolation or exposes a service: a privileged container, a host namespace, the Docker socket, a sensitive host folder, an added capability, seccomp turned off, shared mount propagation, or a port bound to every host address | CWE-250, CWE-668 | Configuration query | L1 | Code | KICS Docker Compose queries. dclint `no-unbound-port-interfaces`. Added on 17 December 2026 |
| T02-18 | Dependency that a plugin's jar can carry although the host supplies it, such as a Keycloak dependency of a provider module outside the `provided` scope | None | Configuration query | L3 | Code | The Java services check. Added on 19 December 2026 |
| T02-19 | Host platform version behind the latest release of its line, or on a line that its project no longer supports, such as a Keycloak version in a `pom.xml` or a base image tag. The advisory data misses most of Keycloak's own fixes | None | Configuration query | L3 | Code | The Keycloak version check, against pinned release data. Added on 19 December 2026 |
| T02-20 | Manifest folder that the dependency update tool does not watch, or an ecosystem with manifests and no update entry | None | Configuration query | L3 | Code | The Dependabot coverage check, for `maven`, `docker`, `github-actions`, `npm`, `bun`, `pip`, `uv`, `nuget`, `gomod`, `gradle`, `docker-compose`, and `cargo`. Added on 19 December 2026 |
| T02-21 | Package repository or build tool download over plain HTTP, or with TLS certificate checks turned off, such as a Maven repository, mirror, or wrapper download | CWE-319, CWE-295, CWE-494 | Configuration query | L3 | Code | The Maven build check. Added on 20 December 2026 |
| T02-22 | Build extension that loads into the build tool itself and runs in each build, such as a Maven extension. A note | CWE-829 | Configuration query | L3 | Code | The Maven build check. Added on 20 December 2026 |

Row T02-15 was added on 17 December 2026, when ForePass began to run ShellCheck (#428). It holds the ShellCheck errors and warnings that are not logic defects. Row T19-01 holds the logic defects. An unused variable goes to row T06-04, and a Bats `!` that never fails its test goes to row T10-01.

Row T02-16 was added on 17 December 2026, when ForePass began to run hadolint (#430). Row T19-02 was added the same day, when ForePass began to honor the Python version that a target declares to Ruff (#436). It holds the hadolint rules that rows T02-04, T02-05, T02-06, and T02-13 do not hold, and that are not logic defects.

Rows T02-17, T08-13, and T16-11 were added on 17 December 2026, when ForePass began to check Compose files with KICS and Docker Compose (#439). The user chose KICS for the runtime posture of Compose services, and no row held it. A setting that is present and unsafe keeps the KICS severity. A setting that is absent is a note, because it is advice for every service.

PMD joined 13 rows on 21 December 2026 (#450). Each of its 63 default rules serves one of them, and the rows list the rules. No new row was needed.

SpotBugs and Find Security Bugs joined 52 rows on 21 December 2026 (#448). Each row names example patterns, and [SpotBugs for Java](../../docs/forepass/java-spotbugs.md) lists the rest. Rows T01-37 to T01-41, T06-10 to T06-16, and T08-14 were added the same day, so that each bug pattern has a row. The user chose grouped rows over a category alone.

A recount the same day found 220 rows before these, not 221, and 85 at L1, not 86. The counts table now holds the recount. A pattern keeps the level of its SpotBugs category, unless a PMD rule for the same defect sits in another category.

Error Prone and NullAway joined 28 rows on 21 December 2026 (#449), through the checks that Error Prone runs by default. Each of its 654 checks has a row, and [Error Prone for Java](../../docs/forepass/java-errorprone.md) lists them by row. Row T06-17 was added the same day in category 6, as the user chose, for a malformed documentation comment. Each check takes the level of its category. Checks in categories 6 and 8 are notes, and checks in the other categories are warnings. Three logic checks are errors.

The Java properties check of 19 December 2026 reports to row T19-01 (#456). Four defects fail when the application runs. They are a file that Java rejects, a key that never applies, a message that `MessageFormat` garbles, and a theme reference that names no theme. A missing translation is a note in the same row. No new row was needed.

> NOTE: T02-08 matters for ForePass itself as well as for each target. The Trivy incident of March 2026 changed 75 of 76 version tags of a GitHub Action. A workflow that pins actions by commit was not affected by the tag change.

### Category 3: AI-specific security

The references in this category are the identifiers of the OWASP Top 10 for Large Language Model Applications, 2025 edition.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T03-01 | Untrusted content placed in a prompt without separation from instructions | LLM01 | Data-flow analysis | L2 | Code | Opengrep rule. For Java: `forepass.ai.java.request-data-in-system-prompt`, `forepass.ai.java.request-data-joined-with-instructions`, and `forepass.ai.java.parameter-in-system-prompt-template` (#473) |
| T03-02 | Running model that follows injected instructions | LLM01 | Runtime probe | L1 | Live, read-write | garak |
| T03-03 | Model output used in a dangerous sink, such as SQL, a shell, HTML, or `eval` | LLM05 | Data-flow analysis | L2 | Code | Opengrep rule. For Java: `forepass.ai.java.model-output-in-dangerous-sink` (#473) |
| T03-04 | Agent tool with more permission than its task needs | LLM06 | Configuration query | L1 | Code | assay. For Java: `forepass.ai.java.tool-argument-in-dangerous-call`, a tool argument in a shell, SQL, a script, a file path, or an outbound address (#473) |
| T03-05 | Secret or personal data placed in a prompt | LLM02 | Data-flow analysis | L2 | Code | Opengrep rule. For Java: `forepass.ai.java.secret-in-prompt` (#473) |
| T03-06 | Secret or internal rule stored in a system prompt | LLM07 | Pattern match | L2 | Code | Opengrep rule. For Java: `forepass.ai.java.secret-in-system-prompt` (#473) |
| T03-07 | Retrieval query on a vector store without the tenant filter that sibling queries have | LLM08 | Outlier check | L3 | Code | Custom. For Java: `forepass.ai.java.vector-search-without-tenant-filter`, which compares the vector searches that Opengrep collects. It runs with the tenancy model `column` (#473) |
| T03-08 | Model call without a limit on tokens, cost, or calls for each user | LLM10 | Outlier check, pattern match | L2 | Code | Opengrep rule. Partly checkable. For Java: `forepass.ai.java.model-call-without-token-limit` (#473) |
| T03-09 | Model file or dataset loaded from an unpinned source, or in an unsafe format such as `pickle` | LLM03 | Pattern match | L2 | Code | Opengrep rule, Bandit. For Java: `forepass.ai.java.model-from-unpinned-source` and `forepass.ai.java.model-in-unsafe-format` (#473) |
| T03-10 | Model, dataset, or embedding file loaded without a limit on its size or memory use | LLM10 | Pattern match | L2 | Code | Opengrep rule. For Java: `forepass.ai.java.model-loaded-from-request-without-size-limit`, a loader that reads what a request names (#473) |

### Category 4: concurrency correctness

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T04-01 | Data race on shared state | CWE-362 | Data-flow analysis | L1 | Code | Infer# (maintenance state unknown). PMD's `DoubleCheckedLocking`, `UnsynchronizedStaticFormatter`, and `AvoidMessageDigestField` for Java. SpotBugs' concurrency patterns, such as `IS2_INCONSISTENT_SYNC`. Error Prone's `GuardedBy` and `DoubleCheckedLocking` for Java. Infer's RacerD for Java, with `THREAD_SAFETY_VIOLATION` and the other race types (#459) |
| T04-02 | Synchronous wait on asynchronous code, such as `.Result` or `.Wait()`, which can exhaust the thread pool | CWE-400 | Pattern match | L1 | Code | Roslyn analyzers. Rule identifiers to confirm in step 3 |
| T04-03 | Asynchronous method that returns `void` in C# | None | Pattern match | L1 | Code | Roslyn analyzers |
| T04-04 | Cancellation token that a method receives but does not pass on | None | Pattern match | L1 | Code | Roslyn analyzers |
| T04-05 | Promise or task that the code starts and never awaits | None | Pattern match | L1 | Code | typescript-eslint, Roslyn analyzers. Error Prone's `FutureReturnValueIgnored` for Java |
| T04-06 | Blocking call inside an asynchronous path, such as synchronous file input in Node.js or in Python `asyncio` | CWE-400 | Pattern match | L2 | Code | Opengrep rule. Infer's Starvation types for Java, such as `STRICT_MODE_VIOLATION`, for blocking work on Android's UI thread (#459) |
| T04-09 | Check-then-act race, where a state changes between the check and the use | CWE-367 | Pattern match, systematic test | L2 | Code | Opengrep rule. Partly checkable. PMD's `NonThreadSafeSingleton` for Java. SpotBugs' `LI_LAZY_INIT_STATIC` for Java |
| T04-10 | Handler that is not idempotent but receives retried messages or requests | None | Outlier check | L3 | Code | Custom. Partly checkable |
| T04-11 | Defect in the design of a workflow or a concurrency protocol, such as a deadlock or a lost message | None | Model check | P | Code | TLA+. Proposal P-03. PMD's `UseNotifyAllInsteadOfNotify` and `DontCallThreadRun` for Java. SpotBugs' `RU_INVOKE_RUN` and `NO_NOTIFY_NOT_NOTIFYALL`. Error Prone's `DeadThread` and `WaitNotInLoop` for Java. Infer's `DEADLOCK`, `STARVATION`, and `ARBITRARY_CODE_EXECUTION_UNDER_LOCK` for Java (#459) |
| T04-13 | Wrong kind of lock, such as a process-local lock on a resource that several instances share. Other examples are a lock on a public object or a string, and locks taken in different orders | CWE-667, CWE-833 | Pattern match | L2 | Code | Opengrep rule, Roslyn analyzers. Partly checkable. SpotBugs' `DL_SYNCHRONIZATION_ON_SHARED_CONSTANT` and Find Security Bugs' `USO_` and `USBC_` patterns for Java. Error Prone's `SynchronizeOnNonFinalField` and `LockOnBoxedPrimitive` for Java |
| T04-14 | Request-scoped value captured by a longer-lived object, such as a shared service that depends on a scoped service | CWE-488 | Pattern match | L2 | Code | Opengrep rule. Review. From H-09 |
| T04-15 | Response to an asynchronous request written to shared state after a newer request, so that an old answer replaces a new one | CWE-362 | Pattern match | L3 | Code | Custom. Partly checkable. Review. From H-11 |

T04-07, T04-08, and T04-12 moved to category 17 on 8 December 2026.

### Category 5: contracts and interfaces

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T05-01 | API specification that breaks a REST design rule | None | Specification lint | L2 | Code | Spectral or vacuum, with a ruleset from the guides |
| T05-02 | Breaking change between two versions of an OpenAPI specification | None | Specification comparison | L1 | Code | oasdiff |
| T05-03 | Breaking change between two versions of a Protobuf file | None | Specification comparison | L1 | Code | buf |
| T05-04 | Code and specification disagree: an operation exists in one and not in the other | None | Specification comparison | L2 | Code | Step 3. Needs a specification generated from the code |
| T05-05 | Operation without a version in its path or header | None | Specification lint | L2 | Code | Spectral or vacuum rule |
| T05-06 | Serialization setting that differs from sibling types, such as casing, null handling, or enum form | None | Outlier check | L3 | Code | Custom |
| T05-08 | Response that returns a stored entity instead of a response model, which exposes internal fields | OWASP API3:2023 | Pattern match, outlier check | L2 | Code | Opengrep rule. Find Security Bugs' `ENTITY_LEAK` for Java |
| T05-09 | Error response that does not use the standard error format of the API | None | Specification lint, runtime probe | L2 | Code, live | Spectral or vacuum rule |
| T05-10 | Failure hidden by a default or substitute value, or an exception caught and discarded. The section "Severity of hidden failures (H-13)" sets the severity | CWE-390, CWE-1069 | Pattern match, data-flow analysis | L2 | Code | Opengrep, Ruff, .NET analyzers, ESLint. From H-13. PMD's `EmptyCatchBlock`, `ReturnFromFinallyBlock`, and `DoNotThrowExceptionInFinally` for Java. SpotBugs' `DE_MIGHT_IGNORE` and `DE_MIGHT_DROP` for Java. Error Prone's `EmptyCatch` and `Finally` for Java |
| T05-11 | Error handler that maps a broad exception type to a client error status, or a client error to a server error | CWE-755 | Pattern match | L2 | Code | Opengrep rule. Review. From H-14 |

T05-07 moved to category 17 on 8 December 2026.

### Category 6: maintainability

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T06-01 | Exact or renamed repeated code | None | Clone detection | L1 | Code | jscpd version 5, PMD CPD. SpotBugs' `DB_DUPLICATE_SWITCH_CLAUSES` for Java. Error Prone's `DuplicateBranches` for Java |
| T06-02 | Repeated code with small variations | None | Clone detection | L1 | Code | jscpd version 5, PMD CPD |
| T06-03 | Method, file, or nesting depth above the limits in the guides | None | Metric threshold | L1 | Code | `scripts/metrics/`. Error Prone's `DeeplyNested` for Java |
| T06-04 | Dead code: unused functions, unused exports, unreachable statements | None | Pattern match | L1 | Code | Step 3. SQLFluff ST03 for an unused common table expression. plpgsql_check for an unused variable or parameter, and unreachable code, in a PL/pgSQL function. PMD's unused-code rules for Java. SpotBugs' `DLS_DEAD_LOCAL_STORE`, `UPM_UNCALLED_PRIVATE_METHOD`, and `URF_UNREAD_FIELD`. SpotBugs' `UC_USELESS_OBJECT` and `UCF_USELESS_CONTROL_FLOW` for Java. Error Prone's `UnusedMethod` and `UnusedVariable` for Java |
| T06-05 | Excess code: more code than the task needs | None | AI exploration | L1 | Code | ponytail audit command (usefulness not tested). Partly checkable. SQLFluff AM01 for `DISTINCT` with `GROUP BY`. SpotBugs' `RI_REDUNDANT_INTERFACES` and `US_USELESS_SUPPRESSION_ON_METHOD` for Java. Error Prone's `UnnecessaryParentheses` and `ExtendsObject` for Java |
| T06-06 | Commented-out code | None | Pattern match | L2 | Code | Opengrep rule |
| T06-07 | String literal in a conditional where a constant or an enum belongs | None | Pattern match | L2 | Code | Opengrep rule |
| T06-08 | Functions with the same structure that differ in one operation, which one function with a parameter could replace | None | Clone detection | L3 | Code | Step 3. Partly checkable |
| T06-09 | Use of a deprecated API, library call, or workflow command, such as Go's `ioutil.ReadAll` or the GitHub Actions command `::set-output` | CWE-477 | Pattern match | L1 | Code | Opengrep with `dgryski-semgrep-go` for Go. actionlint for GitHub Actions workflows. hadolint for `MAINTAINER` in Dockerfiles. Added on 17 December 2026. PMD's `UnsupportedJdkApiUsage`, `AvoidCallingFinalize`, and `PrimitiveWrapperInstantiation` for Java. SpotBugs' `DM_NUMBER_CTOR` and `FI_EXPLICIT_INVOCATION` for Java. SpotBugs' finalizer patterns, because JEP 421 deprecated finalization for removal, and `UNS_UNSAFE_CALL`. Error Prone's `InlineMeInliner` and `BoxedPrimitiveConstructor` for Java. javac's deprecation and removal warnings for Java, which ForePass enables with `-Xlint:deprecation` |
| T06-10 | Internal state that other code can change. A method returns or stores a mutable object, array, or buffer that the class keeps, or a field is public or static and not final | CWE-374, CWE-766, CWE-500 | Pattern match | L1 | Code | SpotBugs' `EI_EXPOSE_REP`, `EI_EXPOSE_REP2`, and `MS_SHOULD_BE_FINAL` for Java. Added on 21 December 2026. Error Prone's `MutablePublicArray` and `ImmutableEnumChecker` for Java |
| T06-11 | Class that other code in the same process can subvert. Examples are a constructor that throws, which a finalizer attack can use, and an overridable method called from a constructor | CWE-470, CWE-302 | Pattern match | L1 | Code | SpotBugs' `CT_CONSTRUCTOR_THROW` and `MC_OVERRIDABLE_METHOD_CALL_IN_CONSTRUCTOR` for Java. Added on 21 December 2026 |
| T06-12 | Redundant check that the code's own flow already decides. Examples are a null check of a value known to be non-null, and an `instanceof` that always holds | CWE-570, CWE-571 | Pattern match | L1 | Code | SpotBugs' `RCN_REDUNDANT_NULLCHECK_OF_NONNULL_VALUE` and `UC_USELESS_CONDITION` for Java. Added on 21 December 2026. Error Prone's `AlreadyChecked` and `BadInstanceof` for Java |
| T06-13 | Object method or serialization code that breaks its documented contract, such as `equals`, `compareTo`, `clone`, an iterator, or a serializable class | CWE-580, CWE-486 | Pattern match | L1 | Code | SpotBugs' `EQ_CHECK_FOR_OPERAND_NOT_COMPATIBLE_WITH_THIS` and `SE_NO_SERIALVERSIONID` for Java. Added on 21 December 2026. Error Prone's `EqualsGetClass` and `ComparableAndComparator` for Java |
| T06-14 | Error handling that is too broad, or that misses a failure. Examples are a catch of `Exception` that the code does not throw, and an ignored result of `read` | CWE-252, CWE-396, CWE-397 | Pattern match | L1 | Code | SpotBugs' `REC_CATCH_EXCEPTION` and `RR_NOT_CHECKED` for Java. Added on 21 December 2026. Error Prone's `CatchAndPrintStackTrace` for Java |
| T06-15 | Name that misleads the reader. Examples are a class named like an exception that is not one, and a name that a later Java version reserves | None | Pattern match | L1 | Code | SpotBugs' `NM_CLASS_NOT_EXCEPTION` and `NM_FUTURE_KEYWORD_USED_AS_IDENTIFIER` for Java. Added on 21 December 2026. Error Prone's `HidingField` and `BadImport` for Java |
| T06-16 | Maintainability defect in a code construct that no other row holds, because the construct is confusing or prone to error. Examples are a reference comparison of strings and a floating-point equality test | CWE-595, CWE-1077 | Pattern match | L1 | Code | SpotBugs' `ES_COMPARING_STRINGS_WITH_EQ` and `FE_FLOATING_POINT_EQUALITY` for Java. Added on 21 December 2026. Error Prone's `ReferenceEquality` and `OperatorPrecedence` for Java |
| T06-17 | Documentation comment that is malformed or that does not match the code. Examples are an unknown block tag, a `@param` tag for a parameter that does not exist, and a missing summary | None | Pattern match | L1 | Code | Error Prone's Javadoc checks, such as `MissingSummary`, `InvalidParam`, and `InvalidBlockTag`, for Java. Added on 21 December 2026 |

The name jscpd suggests JavaScript, but the tool reads many languages, including C#, Java, Go, and Python. PMD CPD also reads these languages. Research step 3 must measure the quality of each tool for each tier 1 language.

### Category 7: architecture conformance

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T07-01 | Layer violation, such as a controller that calls the database directly | None | Pattern match | L2 | Code | Step 3. Needs an import graph. ArchUnit and jdeps for Java, with the section `[architecture]` (#474). Added on 27 December 2026 |
| T07-02 | Dependency between two components that the design forbids | None | Pattern match | L2 | Code | Step 3. Needs an import graph. ArchUnit and jdeps for Java, with the section `[architecture]` (#474). Added on 27 December 2026 |
| T07-03 | Circular dependency between modules | None | Pattern match | L1 | Code | Step 3. ArchUnit and jdeps for Java, with the section `[architecture]` (#474). Added on 27 December 2026 |
| T07-04 | Component that differs in structure from its siblings, such as one service without a health endpoint | None | Outlier check | L3 | Code | Custom, with the knowledge layer (O3) |
| T07-05 | Drift from the stated design: a designed component is missing, or an undesigned component exists | None | Specification comparison | L3 | Code | Custom. Partly checkable |
| T07-06 | Generated file that differs from what its generator produces from the current source. Runs only when the target configuration names the generator command | None | Regenerate and compare | L3 | Code (copy) | Custom. Review. From H-24 |

### Category 8: performance and resource use

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T08-01 | Query without a row limit or pagination | CWE-770 | Pattern match, outlier check | L2 | Code | Opengrep rule |
| T08-02 | Query inside a loop, also called an N+1 query | CWE-1050 | Pattern match | L2 | Code | Opengrep rule |
| T08-03 | Outbound call or database call without a timeout | CWE-1088 | Pattern match, outlier check | L2 | Code | Opengrep rule. ForePass's `forepass.java.outbound-call-without-timeout` for Java |
| T08-04 | Request body or upload without a size limit | CWE-770 | Configuration query, runtime probe | L2 | Code, live | Opengrep rule |
| T08-05 | Expensive or authentication endpoint without the rate limit that its siblings have | CWE-770, CWE-307 | Outlier check | L3 | Code | Custom |
| T08-06 | Full result set loaded into memory before a filter | CWE-400 | Pattern match | L2 | Code | Opengrep rule |
| T08-07 | HTTP client created for each request, which can exhaust sockets | CWE-400 | Pattern match | L2 | Code | Opengrep rule |
| T08-08 | Filter on a column without an index | None | Configuration query | L3 | Code | Custom. Partly checkable |
| T08-09 | Response time that increases past a limit under load | None | Runtime probe | L1 | Live, read-write | k6 |
| T08-10 | File, stream, or request body read fully into memory without a size limit | CWE-770 | Pattern match | L2 | Code | Opengrep rule. PMD's `UseIOStreamsWithApacheCommonsFileItem` for Java |
| T08-11 | Cache entry that a write does not invalidate, so that readers see old data | None | Outlier check | L3 | Code | Custom. Partly checkable |
| T08-12 | Resource acquired and never released in the matching destroy or dispose path, such as a timer, an event listener, a connection, or a disposable object | CWE-772 | Pattern match, data-flow analysis | L1 | Code | Opengrep, .NET analyzers. Review. From H-12. PMD's `CloseResource` for Java. SpotBugs' `OS_OPEN_STREAM`, `ODR_OPEN_DATABASE_RESOURCE`, and `OBL_UNSATISFIED_OBLIGATION`. Error Prone's `MustBeClosedChecker` and `StreamResourceLeak` for Java. Infer's `PULSE_RESOURCE_LEAK` for Java (#459) |
| T08-13 | Container in a Compose file without a memory, CPU, or process limit | CWE-770 | Configuration query | L1 | Code | A ForePass check of the project that Docker Compose resolves, and KICS Docker Compose queries, which read only a file with a `version` key. Added on 17 December 2026 |
| T08-14 | Avoidable work that a code pattern shows. Examples are a value boxed and then unboxed, string concatenation in a loop, and a `keySet` loop that looks up each value | None | Pattern match | L1 | Code | SpotBugs' `SBSC_USE_STRINGBUFFER_CONCATENATION` and `WMI_WRONG_MAP_ITERATOR` for Java. Added on 21 December 2026. Error Prone's `ClassCanBeStatic` and `BoxingComparator` for Java. Infer's `INEFFICIENT_KEYSET_ITERATOR` for Java (#459) |

### Category 9: data handling and privacy

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T09-01 | Personal data or a secret written to a log | CWE-532 | Data-flow analysis | L2 | Code | Opengrep rule. ForePass's `forepass.java.secret-in-log` for Java |
| T09-02 | Personal data sent to a third party, such as an analytics service or a model provider | CWE-359 | Data-flow analysis | L3 | Code | Custom. Needs a list of personal-data fields |
| T09-03 | Sensitive data in a URL query string | CWE-598 | Pattern match, runtime probe | L2 | Code, live | Opengrep rule, ZAP baseline scan |
| T09-04 | Error response that shows a stack trace or internal detail | CWE-209 | Pattern match, runtime probe | L1 | Code, live | Opengrep, ZAP baseline scan. Find Security Bugs' `INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE` for Java |
| T09-05 | Resource type without a deletion path | None | Outlier check | L3 | Code | Custom. Partly checkable |
| T09-06 | Cache key without the tenant identifier that sibling cache keys have | CWE-639 | Outlier check | L3 | Code | Custom |
| T09-07 | Hard delete of user data in a product whose rule is soft delete | None | Pattern match, outlier check | L2 | Code | Opengrep rule |
| T09-08 | Audit log that a writer can change without detection, because it has no hash chain or append-only store | CWE-353 | Configuration query, pattern match | L3 | Code, cloud | Custom. Partly checkable |
| T09-09 | Raw personal identifier in a log where the guide requires a keyed pseudonym | CWE-532 | Data-flow analysis | L2 | Code | Opengrep rule |
| T09-10 | Refusal that tells a caller whether an object exists that the caller cannot see | CWE-204 | Runtime probe, outlier check | L3 | Live | Authorization matrix (custom runner). Review. From H-07 |
| T09-11 | Changing endpoint without the audit call that most sibling endpoints make | CWE-778 | Outlier check | L3 | Code | Custom. Review. From H-20 |

### Category 10: test and documentation quality

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T10-01 | Test with no assertion | None | Pattern match | L1 | Code | Step 3 |
| T10-02 | Test that asserts a constant or a value it just set | None | Pattern match | L2 | Code | Opengrep rule. PMD's `UnnecessaryBooleanAssertion` for Java. Error Prone's `DuplicateAssertion` for Java |
| T10-03 | Skipped or disabled test without a reason | None | Pattern match | L2 | Code | Opengrep rule |
| T10-04 | Code coverage below the limit in the rule settings | None | Metric threshold | L1 | Code | Reads a coverage report when the target has one. Without a report, no finding (Q2). The JaCoCo import for Java reads `jacoco.xml`, and reports a finding only when the setting `coverage_minimum` sets a limit (#460) |
| T10-05 | Tests that do not fail when the code changes, measured by a mutation test | None | Mutation test | L1 | Mutation run | Step 3, such as Stryker, mutmut, and PIT (Q4). PIT runs for Java in `forepass mutate`, with rules `pit.survived` and `pit.no-coverage` (#460). Tests that start containers run in ForePass's test VM with `test_vm = true` (#466) |
| T10-06 | Public interface without a documentation comment | None | Pattern match | L1 | Code | Roslyn analyzers, Step 3 for other languages |
| T10-07 | Document that names a command, option, or path that does not exist | None | Specification comparison | L3 | Code | Custom. Partly checkable |
| T10-08 | Broken link in a document | None | Pattern match | L1 | Code | Step 3 |
| T10-09 | Assertion that never runs. Examples are one in a callback that the test does not await, and one in a loop over a collection that can be empty | None | Pattern match | L2 | Code | Opengrep rule, ESLint. Review. From H-21. PMD's rules for a Java test or set-up method that never runs. Error Prone's `JUnit4TestNotRun` and `AssertionFailureIgnored` for Java |
| T10-10 | Document that names a package version that the registry does not list, or an interface name that the code does not export | None | Advisory lookup, specification comparison | L2 | Code | Custom. Review. From H-22 |

### Category 11: input handling

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T11-01 | Parser or decoder that fails on unusual input | CWE-20 | Fuzz test | P | Code | SharpFuzz, Atheris, Jazzer.js. Jazzer for Java, in `forepass fuzz` (#461). Proposal P-01 |
| T11-02 | Validator that accepts a malformed value | CWE-20 | Property-based test | P | Code | Hypothesis, fast-check, FsCheck. Proposal P-01. Find Security Bugs' `NORMALIZATION_AFTER_VALIDATION` and `MODIFICATION_AFTER_VALIDATION` for Java |
| T11-03 | Request model without the validation that sibling request models have | CWE-20 | Outlier check | L3 | Code | Custom. Find Security Bugs' `STRUTS_FORM_VALIDATION` for Java |
| T11-04 | Lossy conversion: integer overflow, truncation, or loss of decimal precision | CWE-190, CWE-197, CWE-681 | Pattern match, property-based test | L2 | Code | Opengrep rule. Partly checkable. Find Security Bugs' `BAD_HEXA_CONVERSION` for Java. Error Prone's `NarrowingCompoundAssignment` and `ConstantOverflow` for Java |
| T11-05 | Input that causes a server error response | CWE-248 | API fuzz test | L1 | Code (runtime). Live, read-write | Schemathesis |
| T11-06 | Response that does not match its specification for generated input | None | API fuzz test | L1 | Code (runtime). Live, read-write | Schemathesis |
| T11-07 | String field without a maximum length in the specification | CWE-1284 | Specification lint | L2 | Code | Spectral or vacuum rule |
| T11-08 | Identifier compared with case sensitivity in one place and without it in another, or with culture-specific rules | CWE-178 | Pattern match, outlier check | L2 | Code | Roslyn analyzers, Opengrep rule. Error Prone's `DefaultCharset` for Java |
| T11-09 | Comparison of zone-aware and naive date values, or a deprecated naive UTC call | None | Pattern match | L1 | Code | Ruff, Opengrep rule. Review. From H-23. Error Prone's `JavaTimeDefaultTimeZone` and `InvalidTimeZoneID` for Java |

### Category 12: guide conformance

Category 12 has two parts. The first part holds the checks that protect ForePass packages, which the brief defines in the section "ForePass packages". These checks are universal. The second part holds the guide rules in the section "Guide rules" below. Most guide rules are taste checks, off by default. A universal guide rule reports its finding under the known issue that it names.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T12-01 | Target does not reference a ForePass package that its languages need | None | File presence check | L3 | Code | ForePass core |
| T12-02 | Target references a ForePass package below the minimum version | None | Pattern match | L3 | Code | ForePass core |
| T12-03 | Target contains a new suppression of a ForePass rule or of any scanner rule | None | Pattern match | L3 | Code | ForePass core, with the baseline |

### Category 13: live exposure

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T13-01 | API documentation page, such as Swagger UI, served without authentication | CWE-200 | Runtime probe | L2 | Live | Nuclei, with an approved template |
| T13-02 | Debug, administration, or status endpoint open to the internet | CWE-489 | Runtime probe | L1 | Live | Nuclei |
| T13-03 | Weak transport settings: an old TLS version, a weak cipher, or no HSTS | CWE-326, CWE-319 | Runtime probe | L1 | Live | testssl.sh |
| T13-04 | Missing or weak security headers, such as a content security policy, or a permissive CORS response | CWE-693, CWE-942 | Runtime probe | L1 | Live | ZAP baseline scan |
| T13-05 | Forgotten host, such as an old staging host or an old API version | OWASP API9:2023 | Runtime probe | L2 | Discovery run | Step 3. Listed domains and public sources only. Reports a host and sends it no request (Q5) |
| T13-06 | Operation served without a token | CWE-306 | Runtime probe | L3 | Live | Authorization matrix (custom runner) |
| T13-07 | Operation that returns data of a different tenant | CWE-639 | Runtime probe | L3 | Live | Authorization matrix (custom runner), with test tenants |
| T13-08 | Exposed file, such as `.git/`, `.env`, or a backup file | CWE-538 | Runtime probe | L1 | Live | Nuclei |
| T13-09 | Error response in production that shows internal detail | CWE-209 | Runtime probe | L1 | Live | ZAP baseline scan |
| T13-10 | Login endpoint that accepts unlimited attempts | CWE-307 | Runtime probe | L2 | Live, read-write | Step 3. The profile `read-only` cannot test it |
| T13-11 | Live cookie without the `Secure`, `HttpOnly`, or `SameSite` attribute | CWE-614, CWE-1004 | Runtime probe | L1 | Live | ZAP baseline scan |
| T13-12 | Weakness that makes a denial-of-service attack cheap: an expensive operation without authentication, a size limit, or a rate limit | CWE-770 | Runtime probe | L2 | Live | Step 3. Partly checkable with the profile `read-only` |
| T13-13 | Operation that accepts a token without the role or permission that the operation requires | CWE-285 | Runtime probe | L3 | Live | Authorization matrix (custom runner), with a token for each role |
| T13-14 | TLS endpoint without a hybrid post-quantum key exchange. Reported as an inventory, not as a defect | CWE-327 | Runtime probe | L1 | Live | testssl.sh. Step 3 confirms support |
| T13-15 | Service file that lets anyone on the internet call the service, such as Cloud Run ingress `all` with the invoker IAM check off and no IAP. Reported as a note, because a public site is public by design | CWE-284 | Configuration query | L3 | Code | The Cloud Run check. Added on 19 December 2026 |

### Category 14: cloud posture

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T14-01 | Role broader than the workload needs, such as a basic owner or editor role | CWE-269 | Configuration query | L1 | Cloud | Prowler |
| T14-02 | One service account shared by several workloads | CWE-269 | Configuration query, outlier check | L2 | Cloud | Steampipe query |
| T14-03 | Public storage bucket | CWE-284 | Configuration query | L1 | Cloud | Prowler |
| T14-04 | Firewall rule that opens a management port to all addresses | CWE-284 | Configuration query | L1 | Cloud | Prowler |
| T14-05 | Audit logging turned off | CWE-778 | Configuration query | L1 | Cloud | Prowler |
| T14-06 | Database instance with a public address, or without a TLS requirement | CWE-319 | Configuration query | L1 | Cloud | Prowler |
| T14-07 | Secret in an environment variable of a deployed service instead of in a secret store | CWE-526 | Configuration query | L2 | Cloud | Steampipe query |
| T14-08 | Default network or default service account in use | CWE-1188 | Configuration query | L1 | Cloud, code | Prowler. The Cloud Run check for a service file |
| T14-09 | Key in a cloud key service with a quantum-vulnerable algorithm. Reported as an inventory, not as a defect | CWE-327 | Configuration query | L2 | Cloud | Steampipe query |
| T14-10 | Row-level security that the application role bypasses, because the role owns the table without a forced policy or has `BYPASSRLS`. Also a table with row-level security and no policy, or a partition without its parent's policy | CWE-284 | Pattern match, configuration query | L2 | Code, cloud | Opengrep rule on migrations, database query. From H-04 |

Prowler has fewer checks for GCP than for AWS. One count lists 79 checks for GCP and 576 for AWS. Research step 3 must name the Prowler check for each GCP row above, or mark the row as a gap.

The user decided that ForePass writes the missing GCP checks as a separate thread of work. The list of missing checks comes from the CIS Google Cloud Platform Foundations Benchmark and from the rows in categories 14 and 15. It does not come from parity with the AWS checks, because many AWS checks have no GCP equivalent. ForePass writes each check as a Prowler custom check or a Steampipe query, at level L2. ForePass offers each check to the Prowler project, which has an Apache 2.0 license, so that ForePass does not maintain a fork.

### Category 15: identity posture

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T15-01 | Multi-factor authentication not required for each user | CWE-308 | Configuration query | L2 | Cloud | Step 3. Prowler coverage of Google Workspace is unknown |
| T15-02 | More administrator accounts than the user approved, or an administrator account in daily use | CWE-250 | Configuration query | L2 | Cloud | Steampipe query |
| T15-03 | Service account key older than the rotation limit | CWE-324 | Configuration query | L1 | Cloud | Prowler |
| T15-04 | Account of a person who left the organization | None | Configuration query | L3 | Cloud | Custom. Needs a list of current staff. Partly checkable |
| T15-05 | User from an outside domain with access to the project | CWE-284 | Configuration query | L2 | Cloud | Prowler, Steampipe query |
| T15-06 | Package registry or domain registrar account without multi-factor authentication | CWE-308 | None | Not checkable | None | Manual check. See the brief, section "Rules for publishing packages" |
| T15-07 | Identity-provider client that permits more grant types, redirect addresses, or scopes than its siblings | CWE-284 | Configuration query, outlier check | L2 | Code, cloud | Custom, on a realm export. Partly checkable. Review. From H-08 |
| T15-08 | Identity provider whose deployed configuration keeps a bootstrap administrator after the first start, such as Keycloak's `KC_BOOTSTRAP_ADMIN_PASSWORD` | None | Configuration query | L3 | Code | The Cloud Run check. Added on 19 December 2026 |
| T15-09 | Identity provider deployed with a development setting: Keycloak `start-dev`, `hostname-strict` false with no hostname, or a debug root log level | CWE-489 | Configuration query | L3 | Code | The Cloud Run check. Added on 19 December 2026 |

Rows T13-15, T15-08, and T15-09 were added on 19 December 2026, when ForePass began to check Cloud Run service files (#457). The user chose ForePass's own code for these file checks, Q18 of research step 11. No row held a public service in a file, a bootstrap administrator, or a development setting of an identity provider. The same check reports to rows T01-07, T02-04, T14-08, and T16-08.

### Category 16: resilience and cloud design patterns

The user added this category on 8 December 2026. `PROJECT.md` names reliability as a goal of ForePass, and no other category held these issues.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T16-01 | Retry without a limit, or without exponential backoff and random jitter | None | Pattern match | L2 | Code | Opengrep rule |
| T16-02 | External call without the circuit breaker or bulkhead that its sibling calls have | None | Outlier check | L3 | Code | Custom |
| T16-03 | Service without a health endpoint and a readiness endpoint | None | File presence check, runtime probe | L2 | Code, live | Opengrep rule |
| T16-04 | Process that does not handle the shutdown signal or finish its current work before it stops | None | Pattern match | L2 | Code | Opengrep rule |
| T16-05 | Message subscription without a dead-letter queue or a limit on delivery attempts | None | Configuration query | L2 | Cloud | Steampipe query |
| T16-07 | Scheduled job that can run on several instances at the same time | CWE-362 | Pattern match | L2 | Code | Opengrep rule. Partly checkable |
| T16-08 | Service deployed to one zone or one instance, where the target configuration requires high availability | None | Configuration query | L2 | Cloud, code | Steampipe query. The Cloud Run check for a service file, as a note |
| T16-09 | Long work inside a request that belongs in a background queue | None | Pattern match | L3 | Code | Custom. Partly checkable |
| T16-10 | In-memory collection or cache used as a replay guard or a rate-limit counter, in a service that runs on more than one instance | CWE-362 | Pattern match, outlier check | L2 | Code | Opengrep rule. Partly checkable. Review. From H-10. ForePass's `forepass.java.in-memory-replay-guard` for Java |
| T16-11 | Container in a Compose file without a health check, or with an `on-failure` restart policy whose retry count is not the CIS value of 5 | CWE-703 | Configuration query | L1 | Code | KICS Docker Compose queries. Added on 17 December 2026 |

T16-06 moved to category 17 on 8 December 2026. Issue T04-10 covers a retried operation that is not idempotent. Issue T08-03 covers a call without a timeout.

### Category 17: data integrity

The user added this category on 8 December 2026 (HD10). It holds the issues that decide whether stored data stays correct. After tenant isolation, these were the largest group of fixes in the sample application's history. Five rows moved here from other categories and keep their identifiers.

Three strategies against lost updates are legitimate: optimistic control, transactional control, and user-initiated overwrite. ForePass does not choose a strategy for the target. A row reports a write path that uses none of them, or one that claims a strategy but does not apply it. The section "Concurrent edits" explains the strategies.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T04-07 | Update without the version check that sibling entities use for optimistic concurrency | CWE-362 | Outlier check | L3 | Code | Custom |
| T04-08 | Interleaving defect in optimistic concurrency retry logic | CWE-362 | Systematic test | P | Code | Coyote. Proposal P-02 |
| T04-12 | Concurrent edits of one document or record where the last write silently replaces the others, and the product needs merge or conflict detection | CWE-362 | Outlier check, model check | L3 | Code | Custom. Partly checkable. Proposal P-03 for the design |
| T05-07 | Unsafe schema migration, such as a `NOT NULL` column without a default, or an index build that locks a table | None | Pattern match | L1 | Code | Step 3 |
| T16-06 | Database write and message publish that are not atomic, because the code has no transactional outbox | None | Pattern match | L3 | Code | Custom. Partly checkable |
| T17-01 | Request handler that reaches two or more commits outside a shared transaction, such as two calls to `SaveChanges` or `session.commit()` | CWE-662 | Data-flow analysis, pattern match | L3 | Code | Custom. Medium severity, because some separate commits are intended. From H-15 |
| T17-02 | Reference to another table's key without a foreign key, or a foreign-key action that cannot succeed, such as `ON DELETE SET NULL` on a `NOT NULL` column | None | Pattern match | L2 | Code | Custom schema reader. Polymorphic references are the known exception. From H-17 |
| T17-03 | Data model in the code that differs from the database schema, such as in nullability | None | Specification comparison | L1 | Code (copy) | The framework's own check, such as `alembic check` or `dotnet ef migrations has-pending-model-changes`. From H-18 |
| T17-04 | Commit that changes an existing migration file instead of adding a new one | None | Change analysis | L2 | Code | Custom. From H-19 |
| T17-05 | Update that does not require the version that the client read. An example is a `PUT` that does not require `If-Match` | CWE-362 | Specification lint, data-flow analysis, runtime probe | L2 | Code. Live, read-write | Spectral or vacuum rule, custom probe. From H-28 |
| T17-06 | Concurrency conflict resolved by reloading and reapplying the client's change, without the user's choice | CWE-362 | Pattern match | L2 | Code | Opengrep rule. From H-29 |
| T17-07 | User-initiated overwrite that is not a separate, recorded action | None | Outlier check | L3 | Code | Custom. From H-30 |
| T17-08 | Read-modify-write in a transaction without a lock, a version check, or a strong enough isolation level | CWE-362 | Pattern match | L3 | Code | Custom. Partly checkable. From H-31 |
| T17-09 | ETag that does not change on every write, because it comes from a coarse timestamp or from only some fields | None | Pattern match, runtime probe | L3 | Code. Live, read-write | Custom. From H-32 |
| T17-10 | Row that breaks an invariant query from the target configuration | None | Database consistency query | L2 | Live, with database access | ForePass core. From H-16 |

### Category 18: accessibility

The user added this category on 8 December 2026 (HD11). It is on by default for a target with a web front end, and off otherwise (HD12). The column "Reference" gives the success criterion of WCAG 2.2.

Automated tools cannot judge many WCAG criteria, such as whether alternative text is meaningful. A clean accessibility run is weak evidence. The report must not present it as a pass.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T18-01 | Text contrast below the WCAG AA ratio | WCAG 1.4.3 | Runtime probe | L1 | Live | axe-core, Lighthouse. From H-27 |
| T18-02 | Animation that ignores the user's reduced-motion setting | WCAG 2.3.3 | Runtime probe, pattern match | L2 | Live, code | Step 3. From H-27 |
| T18-03 | Control state, such as disabled or expanded, that assistive technology cannot detect | WCAG 4.1.2 | Runtime probe, pattern match | L1 | Live, code | axe-core, eslint-plugin-jsx-a11y. Partly checkable. From H-27 |
| T18-04 | Image without alternative text | WCAG 1.1.1 | Pattern match, runtime probe | L1 | Code, live | eslint-plugin-jsx-a11y, axe-core. The FreeMarker and Velocity template checks (#462) |
| T18-05 | Interactive element that a keyboard cannot reach or operate | WCAG 2.1.1 | Pattern match, runtime probe | L1 | Code, live | eslint-plugin-jsx-a11y, axe-core. Partly checkable. Error Prone's `OutlineNone` for Java |
| T18-06 | Form field without a label | WCAG 1.3.1, 3.3.2 | Pattern match, runtime probe | L1 | Code, live | axe-core, eslint-plugin-jsx-a11y. The FreeMarker and Velocity template checks (#462) |
| T18-07 | Page without a language attribute or a title | WCAG 3.1.1, 2.4.2 | Runtime probe | L1 | Live | axe-core, Lighthouse |

The section "Accessibility tools" lists the other candidates, such as Pa11y and the IBM Equal Access Checker.

### Category 19: logic correctness

The user added this category on 16 December 2026, in decision D32 of the brief. The vendored Opengrep pack `dgryski-semgrep-go` checks Go for likely logic mistakes, and no other category held them. A finding in this category is a universal check, because a logic defect is a correctness defect.

| ID | Issue | Reference | Method | Level | Track | Tools |
|---|---|---|---|---|---|---|
| T19-01 | Likely logic defect that a code pattern shows. Examples are `^` used as a power and a comparison that is always true or always false. Others are a nil check after its guarded use, a sort comparison that is not a strict order, and a path built by joining strings | CWE-480, CWE-570, CWE-571, CWE-476 | Pattern match | L1 | Code | Opengrep with `dgryski-semgrep-go` for Go. ESLint core and typescript-eslint rules for JavaScript and TypeScript. The .NET analyzers, Roslynator, and three compiler warnings for C#. Ruff for Python. ShellCheck for shell scripts. actionlint for GitHub Actions workflows. hadolint for Dockerfiles. Docker Compose `config` and a ForePass port check for Compose files. SQLFluff for SQL. plpgsql_check for the body of each PL/pgSQL function. Jinja, Nunjucks, Handlebars, and ejs-lint for template files, each compiling without rendering, and djLint's template defect rules. The .NET build for Razor files. The FreeMarker template check, for a Keycloak `msg` default that never shows and a message key that no bundle defines. The FreeMarker parse, with FreeMarker 2.3.35 in the template's output format. The Velocity template check, for a macro call that no template defines. The Velocity parse, with Velocity 2.5 and a stub for each custom directive. PMD's logic rules for Java, 34 of them, such as `BrokenNullCheck` and `ImplicitSwitchFallThrough`. SpotBugs' correctness patterns for Java, such as `NP_ALWAYS_NULL`. SpotBugs' `DB_DUPLICATE_BRANCHES`, `SE_BAD_FIELD`, and `ASE_ASSERTION_WITH_SIDE_EFFECT` for Java. Error Prone's `EqualsNaN`, `SelfAssignment`, and `InfiniteRecursion` for Java. NullAway for Java code that marks nullness. Infer's `NULLPTR_DEREFERENCE` and the other Pulse types for Java with no closer row (#459) |
| T19-02 | Code that does not parse on the lowest language version that the target declares, such as a `match` statement in a Python project whose `requires-python` allows 3.9 | None | Pattern match | L1 | Code | Ruff, with the `target-version` or `requires-python` of each folder. Added on 17 December 2026 |
| T19-03 | Plugin registration that fails when the host loads it. Examples are a `META-INF/services` line that Java's `ServiceLoader` cannot load, and a line whose class is missing or is not a subtype of the service. Other examples are a Keycloak provider factory that no services file names, and two factories of one SPI with the same id | None | Pattern match | L3 | Code | The Java services check. Added on 19 December 2026 |
| T19-04 | Plugin built against a host version other than the one it deploys into, such as a Keycloak provider whose `pom.xml` names another version than the Dockerfile's base image. Keycloak marks some SPIs as internal, which any release can change | None | Configuration query | L3 | Code | The Keycloak version check. Added on 19 December 2026 |

Rows T02-18 and T19-03 were added on 19 December 2026, when ForePass began to check `META-INF/services` files and Keycloak providers (#452). The user chose ForePass's own code for these file checks, Q18 of research step 11. A services line whose class does not implement its interface joined row T19-03 on 20 December 2026. The build stage (#447) then gave the check class files. It fails when Keycloak loads the provider, as the row's other failures do, so it is not in category 5.

Rows T02-19, T02-20, and T19-04 were added on 19 December 2026, when ForePass began to check Keycloak versions and Dependabot coverage (#453). Q19 and Q20 of research step 11 decided these checks.

Rows T02-21 and T02-22 were added on 20 December 2026, when ForePass began to check Maven build files (#463). The same change moved rows T02-18, T02-19, T02-20, T13-15, T15-08, T15-09, T19-03, and T19-04 from L1 to L3. Only a custom ForePass check covers each, which the level table calls L3.

## Cross-track issues

A cross-track issue joins a finding from one track with a finding from another track. The normalizer creates it. These issues are the reason for decision D5, which keeps the three tracks in one repository.

| ID | Issue | Joins | Level |
|---|---|---|---|
| X-01 | The code declares an authorization attribute, but production serves the operation without a token | T01-08 (code) with T13-06 (live) | L3 |
| X-02 | Production serves an operation that the code or the specification does not contain | T05-04 (code) with T13-05 (live) | L3 |
| X-03 | The deployed settings differ from the infrastructure-as-code files | T02-07 (code) with T14 rows (cloud) | L3 |
| X-04 | The running image contains a dependency with a known vulnerability | T02-01, T02-03 (code) with the image digest (cloud) | L3 |
| X-05 | The code sets a security header, but the live response does not contain it | Code rule with T13-04 (live) | L3 |
| X-06 | A service account has a permission that the code never uses | T14-01 (cloud) with the cloud calls in the code | L3 |
| X-07 | The code declares a role or permission for an operation, but production accepts a caller without that role | T01-33 (code) with T13-13 (live) | L3 |

The authorization matrix in the brief calls each operation three times. The calls use no token, a low-privilege token, and a token from a different tenant. Issues T13-13 and X-07 need one more call for each role that the target defines. Draft 4 of the brief must state this change.

## Proposals

Decision O4 confirms that ForePass reports proposals. A proposal reports a missing test. The coding agent in the target repository writes the test. A proposal goes in `agent-brief.md` and never fails a run.

| ID | Proposal | When ForePass reports it | Related issues |
|---|---|---|---|
| P-01 | Proposed fuzz target | A function parses, validates, deserializes, or converts untrusted input, and no harness with the fuzz marker covers it | T11-01, T11-02 |
| P-02 | Proposed verification: systematic test | A code path uses optimistic concurrency or retries, and no Coyote test covers it | T04-08 |
| P-03 | Proposed verification: model check | A workflow or protocol has several states and concurrent actors, and the target has no TLA+ model of it | T04-11 |
| P-04 | Proposed package reference | The target does not reference a ForePass package that its languages need | T12-01 |

A proposal is partly checkable. A tool can find the candidate functions by pattern match. A person or an agent must judge which candidates matter most. Research step 4 measures the effort to write each kind of test.

## Guide rules

This section sorts the rules of the instructions template. The guides govern how agents work in the forepass repository (rule A2). ForePass uses them as a source of checks. They do not bind a target.

Each rule belongs to category 12. When a guide rule also describes a known issue, the column "Issue" names that issue. The column "Set" states whether the rule is a universal check or a taste check. A universal rule is on by default, and its finding uses the category of the known issue that it names. A taste rule is off by default. The target configuration turns it on, alone, by group, or with a preset.

One point is open. The brief says that ForePass reads a target's `PROJECT_PROFILE.md` to choose the guides. Rule A5 forbids reading prose documents. `PROJECT_PROFILE.md` is a structured file, so a static reader is possible. Draft 4 of the brief decides. Research step 2 settled the point on 9 December 2026: ForePass does not read the file, and detection uses the file system alone.

### Universal and taste checks

A guide rule is universal when its group is "Security" or "Rules from the example guides", or when it names a universal known issue. Every other guide rule is taste.

One principle sets the exceptions. A guide rule that prescribes one form, name, library, tool, or limit is taste, even when it names a universal known issue. The known issue checks the outcome and stays on. For example, G-SQL-14 prescribes `xmin` for optimistic concurrency. It is taste, but T04-07 still reports an update without any version check.

| Exception | Set | Reason |
|---|---|---|
| G-STY-17, G-STY-33 | Taste | They prescribe a form. T06-04, T06-01, and T06-02 check the outcome |
| G-CMT-07, G-REP-09 | Taste | They prescribe a way of working. T10-07 checks the outcome |
| G-REP-11 | Taste | It prescribes relative links. T10-08 checks for broken links |
| G-ERR-05 | Taste | It prescribes one error format. T05-09 checks that the API uses its own format |
| G-TST-11 | Taste | It prescribes a way to mark flaky tests. T10-03 checks for a skip without a reason |
| G-SEC-10, G-SEC-11 | Taste | They prescribe a column name and a project structure |
| G-API-13 | Taste | It prescribes a library. T11-03 checks for missing validation |
| G-API-16 | Taste | It prescribes a structure. T07-01 checks the target's own layers |
| G-API-22 | Taste | It prescribes a limit. T08-09 uses the target's own limit |
| G-SQL-02 | Taste | It prescribes one isolation design. T14-10 checks a policy that exists |
| G-SQL-14 | Taste | It prescribes one mechanism. T04-07 checks the outcome |
| G-SQL-19 | Taste | It prescribes one migration layout. T17-04 checks for an edited migration |
| G-SQL-06, G-SQL-21 | Universal | G-SQL-06 runs only for the tenancy model `column` (Q3). G-SQL-21 prevents a data race |

Most known issues are universal. These known issues are taste, because each one depends on a limit or a convention: T05-01, T05-05, T06-03, T06-05, T06-06, T06-07, T10-04, and T10-06.

A taste guide rule never turns off the known issue that it names. G-REP-11 is taste, but T10-08 still reports a broken link.

### Rule settings

Style rules and limits depend on the person, the team, or the organization. The user decided on 8 December 2026 that ForePass treats them as settings, not as fixed values (R1). Rule A4 adds that they are taste checks, off by default. The rules work as follows:

1. The instructions template supplies the default value of each setting.
2. A target can change a setting in its own formatter files, such as `.editorconfig`, the ESLint configuration, or the Ruff configuration.
3. A target can also change a setting in a rule-settings section of its ForePass target configuration. This section has priority over the formatter files.
4. When the target turns on a taste check, ForePass reports code that breaks the effective setting.
5. When an effective setting differs from the template default, ForePass reports one informational finding. That finding never fails a run.

Only style rules and limits are settings. A security rule or a correctness rule is not a setting. To accept a security finding, the user uses the accepted-risk register.

| Setting | Default from the template | Rules | Formatter files that can change it |
|---|---|---|---|
| Indentation | Four spaces, no tabs | G-STY-01 | `.editorconfig` |
| Line length | 120 characters | G-STY-02 | `.editorconfig`, ESLint, Ruff |
| Brace style | Allman | G-STY-03, G-STY-04 | `.editorconfig`, ESLint |
| Naming conventions | The naming tables in the language guides | G-STY-11, G-STY-12, G-STY-14 | `.editorconfig`, ESLint, Ruff |
| Method length | 30 lines (Q2) | G-STY-08 | ForePass rule settings only |
| Nesting depth | 3 levels (Q2) | G-STY-09 | ForePass rule settings only |
| Parameter count | 7 | G-STY-10 | ESLint, Ruff |
| Unit test coverage | Below 80 percent fails, below 90 percent informs. Without a coverage report, no finding (Q2) | G-TST-01 | ForePass rule settings only |
| Test name pattern | `MethodName_Scenario_ExpectedBehavior` for C# | G-TST-04 | ForePass rule settings only |
| Prose rules | The limits in `LANGUAGE.md` | G-REP-14 to G-REP-21 | ForePass rule settings only |

Research step 3 must confirm which formatter settings each tool can read.

Three other sections of the target configuration change universal checks. They are not taste settings:

| Section | Effect | Rows |
|---|---|---|
| Query-parameter allow-list | Replaces the default list of pagination parameters. The match ignores case, `_`, and `-` | G-API-15, T09-03 |
| Tenancy model | `column` with a column name, `schema`, `database`, or `none`. Tenant rows run only when the model needs them | G-SQL-01, G-SQL-06, G-SQL-17, T01-09, T03-07, T09-06 |
| Environments | Names each environment and the live profiles that it permits | Live rows |

### Style and construction

Sources: `CODING_STYLE.md`, `CODE_COMPLETE.checklist.md`, `PRAGMATIC_PROGRAMMER.checklist.md`, and the sections "Naming", "File organization", and "Language constructs" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-STY-01 | Use four spaces for indentation and no tabs | CODING_STYLE | Yes | Pattern match | L1 | Taste | |
| G-STY-02 | Keep each source line at or below 120 characters | CODING_STYLE | Yes | Metric threshold | L1 | Taste | |
| G-STY-03 | Use Allman braces where the grammar permits them | CODING_STYLE | Yes | Pattern match | L1 | Taste | |
| G-STY-04 | Use braces around each control-flow body, even for one statement | CODING_STYLE | Yes | Pattern match | L1 | Taste | |
| G-STY-05 | Keep one statement and one expression on each line | CODING_STYLE | Yes | Pattern match | L1 | Taste | |
| G-STY-06 | Keep one type in each file. Nested types beside their owner are permitted | CODING_STYLE | Yes | Pattern match | L2 | Taste | |
| G-STY-07 | Use parentheses around expressions, even when precedence is clear | CODING_STYLE | Partly | Pattern match | L2 | Taste | Q3: mixed operators only |
| G-STY-08 | Keep each function or method at or below 30 lines | CODING_STYLE, CODE_COMPLETE | Yes | Metric threshold | L2 | Taste | T06-03. Q2: default 30 lines |
| G-STY-09 | Keep nesting at three levels or fewer | CODING_STYLE | Yes | Metric threshold | L2 | Taste | T06-03. Q2: default 3 levels |
| G-STY-10 | Give each routine seven parameters or fewer | CODE_COMPLETE | Yes | Metric threshold | L1 | Taste | |
| G-STY-11 | Follow the naming table of each language guide, such as `_camelCase` for C# private fields | CSHARP, JAVASCRIPT, TYPESCRIPT, PYTHON | Yes | Pattern match | L1 | Taste | |
| G-STY-12 | End each asynchronous C# method name with `Async` | CSHARP | Yes | Pattern match | L1 | Taste | |
| G-STY-13 | Give each Boolean a name that states the condition, such as `isEnabled` | CODING_STYLE | Partly | Pattern match | L2 | Taste | |
| G-STY-14 | Name files after the type, in the file-name style of the language | CODING_STYLE, language guides | Yes | Pattern match | L2 | Taste | |
| G-STY-15 | Use a named constant for each number or string that repeats or has a meaning | CODING_STYLE | Partly | Pattern match | L1 | Taste | T06-07 |
| G-STY-16 | Do not leave commented-out code | CODING_STYLE | Partly | Pattern match | L2 | Taste | T06-06 |
| G-STY-17 | Remove unused imports and variables | CODING_STYLE | Yes | Pattern match | L1 | Taste | T06-04 |
| G-STY-18 | Put C# `using` statements inside the namespace | CSHARP | Yes | Pattern match | L1 | Taste | |
| G-STY-19 | Nest C# `#region` blocks one level deep at most | CSHARP | Yes | Pattern match | L2 | Taste | |
| G-STY-20 | Do not mix `Promise.then()` chains with `async` and `await` in one component | JAVASCRIPT | Yes | Pattern match | L2 | Taste | |
| G-STY-21 | Add type annotations to public Python contracts | PYTHON | Yes | Pattern match | L1 | Taste | |
| G-STY-22 | Use strict type checks in TypeScript | TYPESCRIPT | Yes | Configuration query | L2 | Taste | |
| G-STY-23 | Do not use `window as any`. Declare public globals in type declarations | TYPESCRIPT | Yes | Pattern match | L2 | Taste | |
| G-STY-24 | Use a union or `keyof` for a closed set of property names, not an untyped record | TYPESCRIPT | Partly | Pattern match | L2 | Taste | |
| G-STY-25 | Use early returns for guard clauses | CODING_STYLE | Partly | Pattern match | L2 | Taste | |
| G-STY-26 | Initialize each variable on declaration and keep its scope small | CODE_COMPLETE | Partly | Pattern match | L1 | Taste | |
| G-STY-27 | Keep environment details, such as URLs and keys, in configuration | PRAGMATIC_PROGRAMMER | Partly | Pattern match | L2 | Universal | T01-07 |
| G-STY-28 | Avoid chains that break the Law of Demeter, such as `a.b.c.d` | PRAGMATIC_PROGRAMMER | Partly | Pattern match | L2 | Taste | |
| G-STY-29 | Use assertions for invariants and impossible states | CODING_STYLE | No | None | Not checkable | Taste | |
| G-STY-30 | Use names from the domain of the application | CODING_STYLE | No | None | Not checkable | Taste | |
| G-STY-31 | Write explicit code without clever tricks | CODING_STYLE | No | None | Not checkable | Taste | |
| G-STY-32 | Give each routine one task (high cohesion) | CODE_COMPLETE | No | None | Not checkable | Taste | |
| G-STY-33 | Do not duplicate logic, data, or knowledge | PRAGMATIC_PROGRAMMER | Partly | Clone detection | L1 | Taste | T06-01, T06-02 |

### Comments

Source: `COMMENTING.md` and the section "Comments" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-CMT-01 | Give each public type and member a documentation comment: XML comments in C#, JSDoc in JavaScript, docstrings in Python | COMMENTING, language guides | Yes | Pattern match | L1 | Taste | T10-06 |
| G-CMT-02 | Give each named construct a comment, including fields, enums, and constants | COMMENTING | Partly | Pattern match | L2 | Taste | Q3: public and protected members only |
| G-CMT-03 | Write each annotation from the fixed list, in the form `ANNOTATION: Description` | COMMENTING | Yes | Pattern match | L2 | Taste | |
| G-CMT-04 | Comment each significant logic block, such as a transaction, an external call, or an authorization flow | COMMENTING | Partly | Pattern match | L3 | Taste | |
| G-CMT-05 | Write comments under the rules of `LANGUAGE.md` | COMMENTING | Partly | Prose lint | L2 | Taste | |
| G-CMT-06 | Explain what and why, not how. Do not comment obvious code | COMMENTING | No | None | Not checkable | Taste | |
| G-CMT-07 | Keep each comment accurate when the code changes | COMMENTING | No | None | Not checkable | Taste | T10-07 |
| G-CMT-08 | Put tutorials and setup guides in documents, not in comments | COMMENTING | No | None | Not checkable | Taste | |

### Markers

Source: `MARKERS.md` and the section "Navigation markers" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-MRK-01 | Start each significant source file with the header block: COMPONENT, PURPOSE, RELATES, FLOW, and optional SECURITY | MARKERS | Partly | File presence check | L2 | Taste | |
| G-MRK-02 | Start each Markdown file with a comment of the form `<!-- AGENT: ... -->` | MARKERS | Yes | File presence check | L2 | Taste | |
| G-MRK-03 | Mark each public API surface, such as a controller, with `@entrypoint` | MARKERS | Yes | Outlier check | L3 | Taste | |
| G-MRK-04 | Use only the marker tags that `MARKERS.md` defines | MARKERS | Yes | Pattern match | L2 | Taste | |
| G-MRK-05 | Register each `⚓` anchor in `agentknowledge/concepts.yaml` | MARKERS | Yes | Specification comparison | L3 | Taste | |
| G-MRK-06 | Make each `[[Concept]]` link name an existing `⚓` anchor | MARKERS | Yes | Specification comparison | L3 | Taste | |
| G-MRK-07 | Do not put a marker between a documentation comment and its declaration | MARKERS | Yes | Pattern match | L2 | Taste | |
| G-MRK-08 | Do not duplicate a header block in one file | MARKERS | Yes | Pattern match | L2 | Taste | |
| G-MRK-09 | Keep markers current when the responsibility or the flow of the code changes | MARKERS | No | None | Not checkable | Taste | |

The marker index in `scripts/repo_index_lib.py` reads nine tags: `@entrypoint`, `@dependency`, `@maps_to`, the four `@agent:` tags, `[[`, and `⚓`. It does not read `@config`, `@middleware`, `@background`, the flow indicators, or the header fields. It reports no violation. Rules G-MRK-03 to G-MRK-06 can use its data, but they need new code.

### Copyright headers

Source: `COPYRIGHT_HEADER.md`.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-HDR-01 | Give each source file SPDX headers, with at least `SPDX-FileCopyrightText` and `SPDX-License-Identifier` | COPYRIGHT_HEADER | Yes | File presence check | L1 | Taste | |
| G-HDR-02 | Make the license identifier match the repository LICENSE file | COPYRIGHT_HEADER | Yes | Specification comparison | L2 | Taste | |
| G-HDR-03 | Give each file a GUID that no other file uses | COPYRIGHT_HEADER | Yes | Pattern match | L2 | Taste | |
| G-HDR-04 | Include the repository name, the author name and email, and the creation year | COPYRIGHT_HEADER | Yes | File presence check | L2 | Taste | |
| G-HDR-05 | For proprietary software, include the company name from `COPYRIGHT_INFO.md` | COPYRIGHT_HEADER | Partly | File presence check | L2 | Taste | |

### Logging

Source: `LOGGING.md` and the section "Logging" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-LOG-01 | Never log secrets, tokens, passwords, or keys | LOGGING, SECURITY_GUIDELINES | Partly | Data-flow analysis | L2 | Universal | T09-01 |
| G-LOG-02 | Apply masking in the logging framework or formatter, not at each call | LOGGING | Partly | Configuration query | L3 | Taste | |
| G-LOG-03 | Do not set log levels, formatters, or sinks in code. Use configuration | LOGGING | Yes | Pattern match | L2 | Taste | |
| G-LOG-04 | Keep a separate logging configuration for each environment | LOGGING | Yes | File presence check | L2 | Taste | |
| G-LOG-05 | Use structured logs, preferably JSON, in production | LOGGING | Yes | Configuration query | L2 | Taste | |
| G-LOG-06 | Inject the mandatory metadata automatically, including correlation, request, tenant, and user identifiers | LOGGING | Partly | Configuration query | L3 | Taste | |
| G-LOG-07 | Propagate context with `AsyncLocal`, `contextvars`, or `AsyncLocalStorage` | LOGGING | Partly | Pattern match | L2 | Taste | |
| G-LOG-08 | Log each caught exception, with its stack trace and context | LOGGING | Yes | Pattern match | L2 | Taste | |
| G-LOG-09 | Log the default case of each switch statement | LOGGING | Yes | Pattern match | L2 | Taste | |
| G-LOG-10 | Put each DEBUG or TRACE call behind a check that the level is on | LOGGING | Yes | Pattern match | L2 | Taste | |
| G-LOG-11 | Log entry, exit, and each branch at TRACE or DEBUG | LOGGING | Partly | Pattern match | L2 | Taste | Q3: a proposal, not a finding |
| G-LOG-12 | Use HMAC-SHA-256 for user pseudonyms. Base64, `hashCode`, and unkeyed hashes are not permitted | LOGGING | Partly | Pattern match | L2 | Taste | |
| G-LOG-13 | Accept a request identifier from the client, or generate one, and return it in the response | LOGGING | Yes | Runtime probe | L2 | Taste | |
| G-LOG-14 | Permit a change of log level at run time, for each tenant, without a new deployment | LOGGING | Partly | Configuration query | L3 | Taste | |
| G-LOG-15 | Do not let a library take control of the logging pipeline of its host | LOGGING | Partly | Pattern match | L2 | Taste | |
| G-LOG-16 | Do not add a logging dependency when the existing logging interface meets the need | LOGGING | Yes | Outlier check | L2 | Taste | |
| G-LOG-17 | Use each log level with its stated meaning | LOGGING | No | None | Not checkable | Taste | |

### Errors

Source: `LITERATE_ERRORS.md`.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-ERR-01 | Give each custom error a user part (title, narrative, advice) and a technical part (code, correlation identifier, time, detail, context) | LITERATE_ERRORS | Partly | Outlier check | L3 | Taste | |
| G-ERR-02 | Make each error code a unique constant | LITERATE_ERRORS | Yes | Pattern match | L2 | Taste | |
| G-ERR-03 | Do not use technical words, such as "Exception" or "Null", in user messages | LITERATE_ERRORS | Yes | Prose lint | L2 | Taste | |
| G-ERR-04 | Do not use a generic message, such as "An error occurred" | LITERATE_ERRORS | Yes | Pattern match | L2 | Taste | |
| G-ERR-05 | Return API errors in the problem-details format of RFC 7807, with the stated extensions | LITERATE_ERRORS | Yes | Specification lint, runtime probe | L2 | Taste | T05-09 |
| G-ERR-06 | Use the error dialog component, not `alert()` | LITERATE_ERRORS | Yes | Pattern match | L2 | Taste | |
| G-ERR-07 | Do not mix "return null on failure" with "throw on failure" | LITERATE_ERRORS | Partly | Outlier check | L3 | Taste | |
| G-ERR-08 | Wrap each raw downstream error in a message that a person can read | LITERATE_ERRORS | Partly | Pattern match | L2 | Taste | |
| G-ERR-09 | Do not blame the user in an error message | LITERATE_ERRORS | No | None | Not checkable | Taste | |

### Tests

Source: `TESTING.md` and the sections "Testing" and "Coverage" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-TST-01 | Reach at least 80 percent line coverage in unit tests. The target is 90 percent | TESTING | Yes | Metric threshold | L1 | Taste | T10-04. Q2: no coverage report, no finding |
| G-TST-02 | Give each public method or function a unit test | TESTING | Partly | Metric threshold | L2 | Taste | |
| G-TST-03 | Test one scenario in each test | TESTING | Partly | Pattern match | L2 | Taste | |
| G-TST-04 | Name C# tests `MethodName_Scenario_ExpectedBehavior`, with 60 characters or fewer | CSHARP | Yes | Pattern match | L2 | Taste | |
| G-TST-05 | Do not share mutable state between tests, and do not depend on test order | TESTING | Partly | Pattern match | L2 | Taste | |
| G-TST-06 | Do not use unexplained literal values in tests | TESTING | Partly | Pattern match | L2 | Taste | |
| G-TST-07 | Do not mock the class under test, value objects, or pure functions | TESTING | Partly | Pattern match | L2 | Taste | |
| G-TST-08 | Do not use a database, the file system, or the network in a unit test | TESTING | Partly | Pattern match | L2 | Taste | |
| G-TST-09 | Set a timeout on each wait for an asynchronous operation in a test | TESTING | Yes | Pattern match | L2 | Taste | |
| G-TST-10 | Use the test stack of the language guide, such as xUnit, pytest, or Jest | CSHARP, PYTHON, JAVASCRIPT | Yes | Configuration query | L2 | Taste | |
| G-TST-11 | Mark a flaky test with a category and a reason, and track it | TESTING | Partly | Pattern match | L2 | Taste | T10-03 |
| G-TST-12 | Test each migration up and down | TESTING | Partly | File presence check | L3 | Taste | |
| G-TST-13 | Test database constraints against the real engine, not an in-memory substitute | PERSISTENCE | Yes | Pattern match | L2 | Taste | |
| G-TST-14 | Put tests that span components in the root folder `test/`. Keep unit tests with their component | TESTING, REPO | Yes | File presence check | L2 | Taste | |
| G-TST-15 | Confirm that a regression test fails before the fix | TESTING | No | None | Not checkable | Taste | |

### Security

Sources: `SECURITY_GUIDELINES.md`, `SECRET_HANDLING.md`, `AIML_SECURITY.md`, and the section "Security" of each tier 1 language guide.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-SEC-01 | Require authorization by default. Review each anonymous endpoint | SECURITY_GUIDELINES, CSHARP, BACKEND | Yes | Outlier check, configuration query | L3 | Universal | T01-08 |
| G-SEC-02 | Take the tenant from the verified identity, not from a value that the client sends | SECURITY_GUIDELINES | Partly | Data-flow analysis | L3 | Universal | T01-09 |
| G-SEC-03 | Include the tenant identity in keys for caches, jobs, events, and storage | SECURITY_GUIDELINES | Partly | Outlier check | L3 | Universal | T09-06 |
| G-SEC-04 | Limit request size, parse depth, decompression, and execution time | SECURITY_GUIDELINES | Partly | Configuration query | L2 | Universal | T08-04 |
| G-SEC-05 | Do not put secrets in URLs, source, build artifacts, command arguments, or diagnostics | SECURITY_GUIDELINES | Yes | Pattern match | L1 | Universal | T01-07, T09-03 |
| G-SEC-06 | Protect cookie-authenticated state changes against cross-site request forgery | SECURITY_GUIDELINES | Yes | Outlier check, pattern match | L2 | Universal | T01-14 |
| G-SEC-07 | Use explicit request models to prevent mass assignment | SECURITY_GUIDELINES, CSHARP | Yes | Pattern match | L2 | Universal | T01-16 |
| G-SEC-08 | Restrict the destinations of server-side URL fetches | SECURITY_GUIDELINES | Partly | Data-flow analysis | L1 | Universal | T01-05 |
| G-SEC-09 | Run containers with the required privileges only | SECURITY_GUIDELINES | Yes | Pattern match | L1 | Universal | T02-05 |
| G-SEC-10 | Add the suffix `_encrypted` to each column that stores a secret | SECRET_HANDLING | Yes | Pattern match | L2 | Taste | |
| G-SEC-11 | Do not call cryptography libraries from feature code. Use the central secret-protection service | SECRET_HANDLING | Yes | Pattern match | L2 | Taste | |
| G-SEC-12 | Use AES-256-GCM with a new random nonce for each encryption | SECRET_HANDLING | Partly | Pattern match | L1 | Universal | T01-10 |
| G-SEC-13 | Never return a plaintext secret in a response | SECRET_HANDLING | Partly | Data-flow analysis | L3 | Universal | |
| G-SEC-14 | Keep secrets out of the `ToString` output of data-transfer types | SECRET_HANDLING | Yes | Pattern match | L2 | Universal | |
| G-SEC-15 | Store passwords with a password-hashing scheme, not reversible encryption | SECRET_HANDLING | Yes | Pattern match | L1 | Universal | T01-10 |
| G-SEC-16 | Create temporary files through the secure platform interface, not a name and then an open | SECURITY_GUIDELINES, PYTHON | Yes | Pattern match | L1 | Universal | |
| G-SEC-17 | Do not use `SecureString` as the default in new .NET code | CSHARP | Yes | Pattern match | L2 | Universal | |
| G-SEC-18 | Do not use `BinaryFormatter`. Keep Newtonsoft.Json `TypeNameHandling` at `None` | CSHARP | Yes | Pattern match | L1 | Universal | T01-06 |
| G-SEC-19 | Pass values to `FromSqlRaw` separately. Do not interpolate input into SQL | CSHARP, SQL | Yes | Data-flow analysis | L1 | Universal | T01-01 |
| G-SEC-20 | Require HTTPS, and HSTS in production | CSHARP | Yes | Configuration query, runtime probe | L1 | Universal | T13-03 |
| G-SEC-21 | Do not pass external text to `eval`, `Function`, or string timers | JAVASCRIPT, PYTHON | Yes | Data-flow analysis | L1 | Universal | T01-17 |
| G-SEC-22 | Do not pass external content to `innerHTML` or an equivalent sink without a safe transformation | JAVASCRIPT | Yes | Data-flow analysis | L1 | Universal | T01-02 |
| G-SEC-23 | Reject the keys `__proto__`, `constructor`, and `prototype` in arbitrary objects | JAVASCRIPT | Yes | Data-flow analysis | L1 | Universal | T01-20 |
| G-SEC-24 | Validate URL schemes, so that a `javascript:` URL cannot reach a link | JAVASCRIPT | Partly | Data-flow analysis | L2 | Universal | |
| G-SEC-25 | Do not load untrusted `pickle`, unsafe YAML, or a shell command string with `shell=True` | PYTHON | Yes | Pattern match | L1 | Universal | T01-03, T01-06 |
| G-SEC-26 | Pin Python dependencies and verify their hashes | PYTHON | Yes | Configuration query | L2 | Universal | T02-02 |
| G-SEC-27 | Treat external data as `unknown` in TypeScript until a validator checks it | TYPESCRIPT | Partly | Data-flow analysis | L3 | Universal | |
| G-SEC-28 | Keep credentials out of source maps, declarations, and bundles | TYPESCRIPT, SECRET_HANDLING | Yes | Pattern match | L1 | Universal | T01-07 |
| G-SEC-29 | Do not put credentials or authorization rules in a system prompt | AIML_SECURITY | Partly | Pattern match | L2 | Universal | T03-06 |
| G-SEC-30 | Do not promote a role that the client supplies into a system message | AIML_SECURITY | Partly | Data-flow analysis | L2 | Universal | T03-01 |
| G-SEC-31 | Limit tokens, history, attachments, and retrieved context for each model call | AIML_SECURITY | Partly | Pattern match | L2 | Universal | T03-08 |
| G-SEC-32 | Parse structured model output with a strict parser, not a regular expression | AIML_SECURITY | Yes | Pattern match | L2 | Universal | |
| G-SEC-33 | Do not log each prompt and response by default | AIML_SECURITY | Partly | Data-flow analysis | L2 | Universal | T09-01 |
| G-SEC-34 | Do not turn on remote model code or unsafe deserialization to load a model | AIML_SECURITY | Yes | Pattern match | L2 | Universal | T03-09 |
| G-SEC-35 | Use a different database role for run time and for migrations | SQL, SECURITY_GUIDELINES | Partly | Configuration query | L3 | Universal | |
| G-SEC-36 | Do not write custom cryptography or a custom authentication protocol | SECURITY_GUIDELINES | Partly | Pattern match | L2 | Universal | |
| G-SEC-37 | Identify protected data, trusted actors, and misuse before implementation | SECURITY_GUIDELINES | No | None | Not checkable | Universal | |

### APIs and backends

Sources: `backend/API_GUIDELINES.md` and `backend/BACKEND.md`.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-API-01 | Use nouns, not verbs, in resource paths | API_GUIDELINES | Partly | Specification lint | L2 | Taste | T05-01 |
| G-API-02 | Use plural nouns for collections | API_GUIDELINES | Partly | Specification lint | L2 | Taste | T05-01 |
| G-API-03 | Use lowercase kebab-case path segments | API_GUIDELINES | Yes | Specification lint | L2 | Taste | T05-01 |
| G-API-04 | Use camelCase for JSON fields and query parameters | API_GUIDELINES | Yes | Specification lint, runtime probe | L2 | Taste | T05-01 |
| G-API-05 | Support pagination on each list operation, preferably `pageSize`, `pageToken`, and `nextPageToken` | API_GUIDELINES | Yes | Specification lint | L2 | Universal | T08-01 |
| G-API-06 | Return `201 Created` and a `Location` header from each create operation | API_GUIDELINES | Yes | Specification lint, API fuzz test | L2 | Taste | |
| G-API-07 | Return `204 No Content` from a successful delete | API_GUIDELINES | Yes | Specification lint | L2 | Taste | |
| G-API-08 | Put the major version in the path, as `/api/v{major}/` | API_GUIDELINES | Yes | Specification lint | L2 | Taste | T05-05 |
| G-API-09 | Publish a new major version for each breaking change | API_GUIDELINES | Yes | Specification comparison | L1 | Universal | T05-02 |
| G-API-10 | Document each API in OpenAPI, with a description for each operation and parameter | API_GUIDELINES | Yes | Specification lint, file presence check | L1 | Taste | |
| G-API-11 | Give examples of requests and responses in the specification | API_GUIDELINES | Yes | Specification lint | L2 | Taste | |
| G-API-12 | Return data-transfer objects, never Entity Framework entities | API_GUIDELINES, CSHARP | Yes | Pattern match | L2 | Universal | T05-08 |
| G-API-13 | Validate C# request models with FluentValidation | API_GUIDELINES | Yes | Outlier check | L3 | Taste | T11-03 |
| G-API-14 | Apply a hard result limit and an explicit projection to each list or search operation | BACKEND | Yes | Pattern match | L2 | Universal | T08-01 |
| G-API-15 | Do not pass personal data or identifiers in query parameters | BACKEND | Yes | Specification lint | L2 | Universal | T09-03. Q3: an allow-list of parameters |
| G-API-16 | Keep business logic in services, not in HTTP handlers | BACKEND, WORKFLOW | Partly | Pattern match | L2 | Taste | T07-01 |
| G-API-17 | Make each input or output operation asynchronous. Do not use `.Result` or `.Wait()` | BACKEND | Yes | Pattern match | L1 | Universal | T04-02 |
| G-API-18 | Use System.Text.Json, not Newtonsoft.Json | BACKEND | Yes | Pattern match | L2 | Taste | |
| G-API-19 | Set an expiration on each in-memory cache entry | BACKEND | Yes | Pattern match | L2 | Taste | |
| G-API-20 | Turn on response compression, and configure the serializer to omit null values | BACKEND | Yes | Configuration query | L2 | Taste | |
| G-API-21 | Propagate cancellation and release resources on success and on failure | BACKEND | Partly | Pattern match | L1 | Universal | T04-04 |
| G-API-22 | Keep the response time below 100 milliseconds at the 95th percentile | BACKEND | Yes | Runtime probe | L1 | Taste | T08-09 |
| G-API-23 | Run independent input and output operations at the same time | BACKEND | Partly | Pattern match | L2 | Taste | |
| G-API-24 | Put a new backend in `src/service/<service-name>/backend/` | BACKEND, REPO | Yes | File presence check | L2 | Taste | |
| G-API-25 | Use `Task.WhenAll`, not sequential awaits, for independent calls in .NET | BACKEND | Partly | Pattern match | L2 | Taste | |

### SQL and persistence

Sources: `sql/SQL.md` and `PERSISTENCE.md`. The SQL performance rules apply to PostgreSQL only.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-SQL-01 | Give each table a `tenant_id` column, in the shared-table model | SQL | Yes | Pattern match | L2 | Universal | T01-09 |
| G-SQL-02 | Turn on row-level security for each table | SQL | Yes | Pattern match | L2 | Taste | T01-09 |
| G-SQL-03 | Use UUID version 7 for primary keys | SQL | Partly | Pattern match | L2 | Taste | |
| G-SQL-04 | Give each table `created_at` and `updated_at` columns | SQL, PERSISTENCE | Yes | Pattern match | L2 | Taste | |
| G-SQL-05 | Use a partial index when a table has soft-delete columns | SQL | Yes | Pattern match | L2 | Taste | |
| G-SQL-06 | Start almost each index with `tenant_id` | SQL | Partly | Pattern match | L2 | Universal | Q3: tenancy model `column` only |
| G-SQL-07 | Do not use `SELECT *` on a table with large text or JSON columns | SQL | Yes | Pattern match | L2 | Universal | T08-06 |
| G-SQL-08 | Do not use `NOT IN` with a subquery | SQL | Yes | Pattern match | L2 | Taste | |
| G-SQL-09 | Do not use `BETWEEN` for time ranges | SQL | Yes | Pattern match | L2 | Taste | |
| G-SQL-10 | Use `INSERT ... ON CONFLICT`, not `MERGE` | SQL | Yes | Pattern match | L2 | Universal | T04-09 |
| G-SQL-11 | Create each index with `CONCURRENTLY` in a production migration | SQL | Yes | Pattern match | L1 | Universal | T05-07 |
| G-SQL-12 | Set `lock_timeout` at the start of each migration | SQL | Yes | Pattern match | L2 | Universal | T05-07 |
| G-SQL-13 | Use atomic updates for counters, not read, change, and write | SQL | Partly | Pattern match | L2 | Universal | T04-09 |
| G-SQL-14 | Use `xmin` for optimistic concurrency checks | SQL | Partly | Outlier check | L3 | Taste | T04-07 |
| G-SQL-15 | Comment tables, columns, and complex queries | SQL | Yes | Pattern match | L2 | Taste | |
| G-SQL-16 | Bind each value as a parameter. Select dynamic identifiers from a fixed mapping | SQL | Yes | Data-flow analysis | L1 | Universal | T01-01 |
| G-SQL-17 | Scope updates, deletes, joins, imports, and exports to the tenant | SQL | Partly | Outlier check | L3 | Universal | T01-09 |
| G-SQL-18 | Commit related writes in one transaction | PERSISTENCE | Partly | Pattern match | L3 | Universal | T17-01 |
| G-SQL-19 | Keep one migration sequence for each schema, and no editable schema dump beside it | PERSISTENCE | Yes | File presence check | L2 | Taste | T17-04 |
| G-SQL-20 | Keep database files, credentials, backups, and dumps out of tracked source | PERSISTENCE | Yes | Pattern match | L2 | Universal | T01-07 |
| G-SQL-21 | Do not share a context that is not thread-safe between concurrent operations | PERSISTENCE | Partly | Pattern match | L2 | Universal | |
| G-SQL-22 | Ignore Entity Framework computed properties with the Fluent API, not `[NotMapped]` | PERSISTENCE | Yes | Pattern match | L2 | Taste | |
| G-SQL-23 | Use `CHECK` constraints for value rules | SQL | No | None | Not checkable | Taste | |

### CLI tools

Source: `tools/TOOLS.md`. These rules apply to a target with a tool component, and to ForePass itself.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-TOL-01 | Write results to stdout and diagnostics to stderr | TOOLS | Partly | Pattern match | L2 | Taste | |
| G-TOL-02 | Document exit status, cancellation, and partial output | TOOLS | Partly | File presence check | L3 | Taste | |
| G-TOL-03 | Keep argument parsing apart from processing logic | TOOLS | Partly | Pattern match | L2 | Taste | |
| G-TOL-04 | Put a new tool in `src/tool/<tool-name>/`, with its manifest and lock file | TOOLS | Yes | File presence check | L2 | Taste | |
| G-TOL-05 | Keep build output in ignored folders | TOOLS, REPO | Yes | Pattern match | L2 | Taste | |

### Repository records and documents

Sources: `REPO.md`, `WORKFLOW.md`, `DOCUMENTATION.md`, and `LANGUAGE.md`.

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-REP-01 | Keep the root files `PROJECT_PROFILE.md`, `PROJECT.md`, `ADDITIONAL.md`, `CONVERSATION.md`, and `CHANGELOG.md` | REPO | Yes | File presence check | L2 | Taste | |
| G-REP-02 | Keep a status file for each application in `specs/` | WORKFLOW | Yes | File presence check | L2 | Taste | |
| G-REP-03 | Keep `concepts.yaml`, `entities.yaml`, `decisions.yaml`, and `history.jsonl` in `agentknowledge/` | WORKFLOW | Yes | File presence check | L2 | Taste | |
| G-REP-04 | Add to `history.jsonl`, and never remove or change an entry | WORKFLOW | Yes | Specification comparison | L3 | Taste | |
| G-REP-05 | Make each source path in `PROJECT_PROFILE.md` exist, unless the component states "Source state: planned" | REPO | Yes | Specification comparison | L2 | Taste | |
| G-REP-06 | Keep the root operation scripts `build.sh`, `test.sh`, `clean.sh`, and `run.sh` | REPO | Yes | File presence check | L2 | Taste | |
| G-REP-07 | Remove each visible TODO in a project document before publication | PROJECT template | Yes | Pattern match | L2 | Taste | |
| G-REP-08 | Do not mix generated output with authored source | REPO | Partly | Pattern match | L2 | Taste | |
| G-REP-09 | Update documents in the same change as the code | DOCUMENTATION | Partly | Specification comparison | L3 | Taste | T10-07 |
| G-REP-10 | Add a language name to each fenced code block | DOCUMENTATION | Yes | Pattern match | L1 | Taste | |
| G-REP-11 | Use relative links between repository files, and make each link resolve | DOCUMENTATION | Yes | Pattern match | L1 | Taste | T10-08 |
| G-REP-12 | Label each missing image as `[SCREENSHOT: ...]`, `[DIAGRAM: ...]`, or `[VIDEO: ...]` | DOCUMENTATION | Partly | Pattern match | L2 | Taste | |
| G-REP-13 | Add a line to `CHANGELOG.md` for each change that a user can see | WORKFLOW | Partly | Specification comparison | L3 | Taste | |
| G-REP-14 | Do not use semicolons, contractions, or Latin abbreviations such as "e.g." in prose | LANGUAGE | Yes | Prose lint | L2 | Taste | |
| G-REP-15 | Keep descriptive sentences at 25 words or fewer, and instructions at 20 or fewer | LANGUAGE | Partly | Prose lint | L2 | Taste | |
| G-REP-16 | Keep each paragraph at six sentences or fewer | LANGUAGE | Yes | Prose lint | L2 | Taste | |
| G-REP-17 | Use sentence case for headings | LANGUAGE | Yes | Prose lint | L2 | Taste | |
| G-REP-18 | Write dates in a form such as "7 August 2026" | LANGUAGE | Yes | Prose lint | L2 | Taste | |
| G-REP-19 | Use American spelling | LANGUAGE | Yes | Prose lint | L1 | Taste | |
| G-REP-20 | Aim for a reading level of about US grade 7 | LANGUAGE | Partly | Metric threshold | L2 | Taste | |
| G-REP-21 | Use an emoji only as a work marker or a semantic marker | LANGUAGE | Partly | Prose lint | L2 | Taste | |
| G-REP-22 | Use a callout box only for an insight, a safety statement, or a true aside | LANGUAGE | No | None | Not checkable | Taste | |
| G-REP-23 | Separate facts from assumptions, and state risks and unknowns | LANGUAGE | No | None | Not checkable | Taste | |

### Rules from the example guides

`ACCESS_CONTROL.md` and `DELETION.md` describe one product's implementation. The profile of a target selects them as examples. This step did not turn their product-specific names into rules. It took three general rules from their checklists:

| ID | Rule | Source | Check | Method | Level | Set | Issue |
|---|---|---|---|---|---|---|---|
| G-EXM-01 | Check a permission in each controller method that its siblings protect | ACCESS_CONTROL | Yes | Outlier check | L3 | Universal | T01-08 |
| G-EXM-02 | Set the user of each new resource on creation | ACCESS_CONTROL | Partly | Outlier check | L3 | Universal | |
| G-EXM-03 | Give each deletable resource soft delete, restore, and a filter on deleted rows in each read query | DELETION | Partly | Outlier check | L3 | Universal | T09-05 |

### Process rules that leave no evidence

Some rules govern how an agent works, not what the files contain. A tool cannot check them in the files, and this taxonomy does not list them as guide rules. Examples are:

- Write a failing test before the implementation code
- Select design patterns in the planning step
- Ask permission before a change to production code during a test fix
- Read each guide once for each task

The git history can show part of this evidence, such as the order of test commits and code commits. Research step 8 can decide whether that check is worth building.

## Counts

The first table counts the guide rules in each group by the columns "Check" and "Set". The second table counts the known issues in each category. The third table counts the known issues and the guide rules by level.

| Group | Rules | Yes | Partly | No | Universal | Taste |
|---|---|---|---|---|---|---|
| Style and construction | 33 | 19 | 10 | 4 | 1 | 32 |
| Comments | 8 | 2 | 3 | 3 | 0 | 8 |
| Markers | 9 | 7 | 1 | 1 | 0 | 9 |
| Copyright headers | 5 | 4 | 1 | 0 | 0 | 5 |
| Logging | 17 | 8 | 8 | 1 | 1 | 16 |
| Errors | 9 | 5 | 3 | 1 | 0 | 9 |
| Tests | 15 | 6 | 8 | 1 | 0 | 15 |
| Security | 37 | 22 | 14 | 1 | 35 | 2 |
| APIs and backends | 25 | 19 | 6 | 0 | 7 | 18 |
| SQL and persistence | 23 | 15 | 7 | 1 | 12 | 11 |
| CLI tools | 5 | 2 | 3 | 0 | 0 | 5 |
| Repository records and documents | 23 | 14 | 7 | 2 | 0 | 23 |
| Example guides | 3 | 1 | 2 | 0 | 3 | 0 |
| Total | 212 | 124 | 73 | 15 | 59 | 153 |

| Category | Known issues |
|---|---|
| 1. Code security | 41 |
| 2. Supply chain and system security | 22 |
| 3. AI-specific security | 10 |
| 4. Concurrency correctness | 12 |
| 5. Contracts and interfaces | 10 |
| 6. Maintainability | 17 |
| 7. Architecture conformance | 6 |
| 8. Performance and resource use | 14 |
| 9. Data handling and privacy | 11 |
| 10. Test and documentation quality | 10 |
| 11. Input handling | 9 |
| 12. Guide conformance | 3 |
| 13. Live exposure | 15 |
| 14. Cloud posture | 10 |
| 15. Identity posture | 9 |
| 16. Resilience and cloud design patterns | 10 |
| 17. Data integrity | 15 |
| 18. Accessibility | 7 |
| 19. Logic correctness | 4 |
| Total | 235 |

| Level | Known issues | Guide rules |
|---|---|---|
| L1 | 100 | 41 |
| L2 | 81 | 129 |
| L3 | 49 | 27 |
| P | 4 | 0 |
| Not checkable | 1 | 15 |

## Gaps found in the guides

The reading found differences between the guides and the template's own tools. A checker cannot use a rule until each difference has one answer.

| # | Gap | Effect on ForePass |
|---|---|---|
| 1 | `CODING_STYLE.md` sets a limit of 30 lines for a method. `REPO_METRICS.md` counts a method as long above 50 lines | Answered by Q2. The default is 30 lines |
| 2 | The text of `CODING_STYLE.md` permits nesting of "3-4 levels". Its checklist states "Maximum three levels". `REPO_METRICS.md` flags nesting above 4 | Answered by Q2. The default is 3 levels |
| 3 | `TESTING.md` sets 80 percent minimum coverage and 90 percent as the target. `WORKFLOW.md` requires 90 percent before a refactor | Answered by Q2. Below 80 percent fails, and below 90 percent informs |
| 4 | The code in `scripts/metrics/` computes complexity but reports no violation. The specification in `REPO_METRICS.md` describes a gate mode, long-file counts, and long-method counts that the code does not implement | ForePass cannot use the metrics tool as an L1 checker for G-STY-08 and G-STY-09. These rules are L2 until the tool or a replacement reports violations |
| 5 | The marker index reads nine of the tags in `MARKERS.md` and no header fields | Rules G-MRK-01 to G-MRK-06 need new code |
| 6 | No guide gives a rule for Dockerfiles or container base images. Only `BACKEND.md` states where a Dockerfile belongs | Answered by Q7. A suggestion for the `instructions` repository. ForePass checks Dockerfiles through the known issues in category 2 |
| 7 | The forepass repository fails rule G-HDR-02. Its own Markdown files carry the header `SPDX-License-Identifier: MIT`, but `LICENSE` states that new project files use GPL-3.0-or-later | Answered by Q8. Files generated by the template keep MIT. Files created in this repository use GPL-3.0-or-later |
| 8 | Some guides do not obey `LANGUAGE.md`. For example, the title "Code Commenting Guide for AI Coding Agents" is not in sentence case | A prose lint over the template itself will report findings. The rule packs must exclude `instructions/` or the user must fix the guides |

## Decisions on Draft 1

The user made these decisions on 8 December 2026, in answer to questions about the comments on Draft 1:

| # | Decision |
|---|---|
| R1 | Style rules and limits are settings. The template supplies defaults. The target's formatter files and its ForePass rule settings can change them. A difference from the guide is an informational finding |
| R2 | Category 16, "Resilience and cloud design patterns", holds the issues for retries, circuit breakers, health endpoints, shutdown, dead-letter queues, and the transactional outbox |
| R3 | ForePass reports quantum-vulnerable cryptography as an informational inventory that never fails a run. The user can raise its severity for each target |
| R4 | ForePass writes the GCP checks that Prowler lacks, as a separate thread of work. The list comes from the CIS GCP benchmark and the rows in categories 14 and 15. ForePass offers each check to the Prowler project |

Decisions R1 to R3 change the brief. Rule A4 in the section "Answers to Q1 to Q8" replaces part of R1. `specs/forepass.status.md` lists the changes for Draft 4.

## Answers to Q1 to Q8

The user answered each question on 8 December 2026, one question at a time. Draft 3 of this document applies the answers. Until then, the rows above still show the Draft 2 text.

### Rules that apply across the taxonomy

The discussion of Q2 set four rules. They change how the whole taxonomy reads.

| # | Rule |
|---|---|
| A1 | ForePass never changes a file in the target, such as source code, build files, or configuration. It writes only its own output, in one folder. The default folder is `.forepass/history`. The target configuration can rename it |
| A2 | The guides in `instructions/` govern how agents work in the forepass repository. They do not define what ForePass checks in a target. Only `specs/` defines that |
| A3 | ForePass has universal checks and taste checks. Universal checks cover security, correctness, and data handling. They are on by default |
| A4 | Taste checks cover style, naming, comments, markers, limits, and test conventions. They are off by default. The target configuration turns each check, or a named group of checks, on |
| A5 | ForePass does not read a target's prose documents, because that needs a language model. ForePass stays static where it can |

Rule A4 replaces part of decision R1. The template values are now the defaults of taste checks that a target turns on. A target that turns on no taste checks gets no style findings.

Proposed, not yet confirmed: a fixed preset, `instructions-template`, holds the template values. A target that uses the template turns on that preset with one line. The preset is static data in ForePass.

### Answers

| # | Question | Answer |
|---|---|---|
| Q1 | Do you accept the five new methods: metric threshold, file presence check, prose lint, advisory lookup, and clone detection? | Accepted. The five methods join the method table in Draft 4 of the brief |
| Q2 | Which limits does ForePass check: 30 or 50 lines for a method, 3 or 4 levels of nesting, 80 or 90 percent coverage? | Accepted as defaults for taste checks: 30 lines for a method and 3 levels of nesting. Coverage below 80 percent fails, and below 90 percent informs. ForePass need not detect coverage. A target without a coverage report gets no coverage finding |
| Q3 (a) | G-STY-07: parentheses around each expression, or only around mixed operators? | Mixed operators only, such as `a + b * c`. Taste check |
| Q3 (b) | G-CMT-02: a comment on each private field and local constant too? | Public and protected members only. Taste check |
| Q3 (c) | G-LOG-11: a log call on each branch? | A proposal, not a finding. It never fails a run. Taste check |
| Q3 (d) | G-API-15: are identifiers forbidden in query parameters, including page tokens and filters? | An allow-list. Any query parameter outside the list is suspect. Universal check, low severity. See the notes below the table |
| Q3 (e) | G-SQL-06: which indexes may omit `tenant_id`? | The target configuration describes the tenancy model. See the notes below the table |
| Q4 | Do you add mutation testing (T10-05)? | Yes, as a separate category of run. See the notes below the table |
| Q5 | Is the discovery of forgotten hosts (T13-05) in scope for the profile `safe`? | No. Discovery is a separate category of run, off by default. The user also renamed the live profiles. See the notes below the table |
| Q6 | Does ForePass take only general outlier rules from `ACCESS_CONTROL.md` and `DELETION.md`, and no product-specific names? | Yes. G-EXM-01 to G-EXM-03 are universal checks. The outlier check learns the pattern from the target, so it imposes no preference. A target that uses hard delete everywhere gets no G-EXM-03 findings |
| Q7 | Do you want a guide rule for Dockerfiles in the instructions template (gap 6)? | Yes, as a suggestion for the `instructions` repository. Nothing changes in ForePass. The user's projects use Docker. ForePass checks Dockerfiles through the known issues in category 2 |
| Q8 | Which license header is correct for new forepass files? | Files created in this repository, such as `specs/` and `src/`, use GPL-3.0-or-later. Files that the template generated keep MIT, even after project changes, because they carry the notices of the original repository |

### Notes on Q3 (d)

ForePass hardcodes no parameter name, because repositories name the same parameter in different ways:

- The target configuration's allow-list replaces the default list entirely.
- The default list covers common forms of pagination, such as `page`, `pageToken`, `cursor`, `offset`, `limit`, and `per_page`.
- The match ignores case, `_`, and `-`. So `page_size`, `pageSize`, and `page-size` count as one name.

### Notes on Q3 (e)

The target configuration gets a tenancy section. It states how the backend separates tenants:

| Model | Meaning |
|---|---|
| `column` | A column in each table holds the tenant. The section names the column, such as `tenant_id`, `account_id`, or `org_id` |
| `schema` | Each tenant has its own database schema |
| `database` | Each tenant has its own database |
| `none` | The backend has one tenant, or the user skips the tenant checks |

The index check runs only for the model `column`. Without a tenancy section, the check does not run. The other rows that mention tenants also use this section, such as T03-07, T09-06, G-SQL-01, and G-SQL-17.

ForePass reads this section as `[tenancy]`, with the keys `model` and `column` (#473). An outlier check of a tenant row also reads `outlier_share`. A member without the tenant filter is an outlier only when the filtered members are more than this share of the group. The default is 0.5.

### Notes on Q4

Mutation testing changes code and runs the target's tests, so it never runs in the target itself:

1. Copy the repository to a folder outside the target.
2. Run clean, build, and tests in the copy, with the commands from the target configuration.
3. Run mutation testing in the copy.
4. Delete the copy.

The expected use is one scheduled CI run each week. Research step 3 finds the tools, such as Stryker, mutmut, and PIT.

### Notes on Q5

Discovery is off by default. The limits proposed for Q5 still apply when the user turns it on:

- ForePass queries only the domains that the target configuration lists.
- ForePass uses public sources only, such as DNS records and certificate transparency logs. It does not guess subdomain names.
- ForePass reports each host that it finds and that the configuration does not name. It sends no request to that host.

The live track gets two profiles in place of `safe` and `staging`:

| Profile | What it sends |
|---|---|
| `read-only` | Read-only requests at a limited rate. No attack payloads |
| `read-write` | Active attack payloads, API fuzz tests, and AI exploration |

The target configuration names each environment, such as `production` and `preprod`. It states which profiles each environment permits. For example, `preprod` permits `read-write` and `production` permits only `read-only`. ForePass refuses a profile that the configuration does not permit. Without a statement, ForePass permits only `read-only`. Decision D14 still applies: `read-write` on production is possible only against the named test tenants that the configuration allows.

### Other decisions in the same review

| # | Decision |
|---|---|
| A6 | ARTEX (https://github.com/jiwoochris/artex-global) is a candidate framework for AI exploration. Research step 3 examines it with Strix, CAI, Shannon, and PentAGI. Step 3 also looks for other open-source frameworks of this kind |
| A7 | An AI exploration framework needs only a target endpoint, such as `http://localhost:8080`. Its model settings come from environment variables or command-line options |

The README of ARTEX states facts that step 3 must weigh. It is an autonomous penetration-testing system, not a code scanner. Its license is AGPL-3.0, which is class A. It adds a covenant that limits use to locally isolated environments. It reports that the original project was used in data breaches in October 2026. The original repository is unreachable. ARTEX runs as a server with a web interface and PostgreSQL, and it exports findings as CSV.

### Changes applied in Draft 3

Draft 3 applied each item in this list. The section "Changes from Draft 2" summarizes the result.

1. Mark each guide rule as a universal check or a taste check. Category 12 then holds only the taste checks and the universal checks from the template.
2. Apply the answers to the rows G-STY-07, G-STY-08, G-STY-09, G-CMT-02, G-LOG-11, G-API-15, G-SQL-06, G-TST-01, G-EXM-01 to G-EXM-03, T10-04, T10-05, and T13-05.
3. Decide whether discovery and mutation testing are also issue categories, or only categories of run. Draft 3 treats them as runs, shown in the column "Track". Their issues stay in categories 10 and 13.
4. Close gaps 6 and 7. Gap 6 becomes a suggestion for the `instructions` repository. Gap 7 follows the answer to Q8.
5. Add the result of the check against the local repository histories. The next section records it.
6. Apply the decisions HD1 to HD12 on that check. Draft 3 then has 18 categories.
7. State the generic signal for each H row before assigning it a T identifier. Rows H-01, H-07 to H-12, H-14, and H-20 to H-24 were accepted without individual discussion.
8. Apply HD12: category 18 is on by default for a target with a web front end.

## Check against local repository histories

The user proposed this check on 8 December 2026. A defect that a team fixed in a real repository is evidence of a real issue. If a fix fits no row, the taxonomy has a gap.

### What the check read

| Repository | Content | Decision records read | Fix commits read |
|---|---|---|---|
| The sample application | A multi-tenant web application, C# and TypeScript | 111 titles | 883 subjects |
| The sample identity provider | A Keycloak identity provider, Java | 23 titles | 32 subjects |
| `~/Work/pvk2007/theme` | An open-source component library, TypeScript | 262 titles | 316 subjects |
| `~/Work/pvk2007/rapid` | Applications for macOS, iOS, and iPadOS, Swift | 33 titles | 33 subjects |

A fix commit is a commit whose message mentions a fix, a bug, a revert, a regression, security, a leak, a race, or a crash. The check left out commits about style, visual design, documentation, and user-interface interaction. In `theme`, this removed 113 of 429 fix commits. In the sample application, the second half of the list also left out 7 commits about compliance documents. The check read four decision records in full, to confirm the largest themes. It did not read the files `history.jsonl`. It changed nothing in the four repositories.

### Themes that existing rows cover

These fixes match existing rows. They confirm that the rows describe real defects:

- Cross-tenant reads. One series in the sample application reduced the reads without a tenant from 106 to 0 (T01-09, T13-07).
- Endpoints without an authorization check (T01-08), and secrets committed to the repository (T01-07).
- Open redirect after sign-in (T01-13), and HTML injection through model output (T01-02, T03-03).
- Lost updates and retried writes (T04-07, T04-10, T04-12), and cache entries that a grant does not invalidate (T08-11).
- Dependency advisories (T02-01), and actions pinned by tag (T02-08).
- Tests with no assertion (T10-01). A `theme` test stayed green after its guard was deleted, which is the case that mutation testing detects (T10-05).

### New issues

The identifiers H-01 to H-27 are provisional. Draft 3 assigned each accepted issue a row in its category. The column "Draft 3" names that row.

| # | Issue | Evidence | Category | Method | Level | Draft 3 |
|---|---|---|---|---|---|---|
| H-01 | Message handler that does not check the sender's origin, or a message posted to any origin | The sample application: the shell and each app act only on messages from the site | 1 | Pattern match | L1 | T01-35 |
| H-02 | Script or stylesheet loaded from a third-party host without an integrity hash, or from a URL without an exact version | `theme`: serve the dependency closure at fixed URLs with integrity hashes. The sample application: each library loads with its integrity hash | 2 | Pattern match | L1 | T02-13 |
| H-03 | Bundled third-party component without an entry in the third-party notices, or with a license that the target does not permit | The sample application: the notices did not list ANTLR or the 15 libraries that Vditor loads. `rapid`: package the complete licenses | 2 | Advisory lookup, file presence check | L2 | T02-14 |
| H-04 | Row-level security that the application role bypasses, because the role owns the table and the table does not force the policy. Also a table with row-level security and no policy, and a partition without the policy of its parent | The sample application: the policies were bypassed on 50 of 54 tables, because the application connects as the table owner. A parent table had row-level security and no policy. The policy did not reach the partitions of the audit table | 1 | Pattern match, configuration query | L2 | T14-10 |
| H-05 | Read path that skips a policy step that sibling read paths apply, such as a deny rule | The sample application: only two read paths evaluated deny rules. An owner rule answered before the deny rules | 1 | Outlier check | L3 | T01-36 |
| H-06 | Permission that the code requires but no seed or migration creates, or the reverse | The sample application: ten endpoints required permission rows that the seed did not create | 1 | Specification comparison | L3 | T01-33 |
| H-07 | Refusal that tells a caller whether an object exists that the caller cannot see | The sample application: a refusal must not name what the caller cannot see | 9 | Runtime probe, outlier check | L3 | T09-10 |
| H-08 | Identity-provider client that permits more grant types, redirect addresses, scopes, or protocol mappers than it needs | The sample identity provider: reject grant types other than authorization code at registration. Restrict protocol mapper types. Test a redirect to an attacker's domain | 15 | Configuration query | L2 | T15-07 |
| H-09 | Request-scoped value captured by a longer-lived object, such as a tenant read when a shared service is built | The sample application: the request tenant is read at use, not when the container builds the service | 4 | Pattern match | L2 | T04-14 |
| H-10 | State that must be shared across instances but is kept in one process, such as a replay cache or a rate-limit counter | The sample identity provider: the in-memory replay cache was replaced with a distributed store | 16 | Pattern match, outlier check | L2 | T16-10 |
| H-11 | Asynchronous response applied after a newer request, so that an old answer replaces a new one | The sample application and `theme`: a slow search answer replaced a newer one. `rapid`: cancel stale clipboard requests | 4 | Pattern match | L3 | T04-15 |
| H-12 | Resource that the code acquires and never releases, such as a timer, an event listener, a connection, or a disposable object | `theme`: timers were not cancelled on destroy. The sample application: an event listener leak, database contexts not disposed, and one browser leaked for each test | 8 | Pattern match, data-flow analysis | L1 | T08-12 |
| H-13 | Failure hidden by a default or substitute value, or an exception caught and discarded, so that the caller cannot tell that the operation failed | `theme`: a substitute object answered a failed read with an empty document, and autosave wrote it over live sessions. The sessions were not recoverable | 5 | Pattern match, outlier check | L2 | T05-10 |
| H-14 | Error mapping that turns an unexpected exception into a client error, or a client error into a server error | The sample application: only the API's own exceptions become 4xx refusals. A library exception is a 500 | 5 | Pattern match | L2 | T05-11 |
| H-15 | Related writes in one operation that commit in separate transactions, or a controller that writes outside the service transaction | The sample application: a share, its grant, and its links now commit together. A permanent delete revokes access grants in the same transaction | 4 | Outlier check | L3 | T17-01 |
| H-16 | One fact stored in several places that separate code paths update, so that the stores can disagree | The sample application: three stores disagreed about whether a resource was deleted | 4 | Database consistency query, outlier check | L3 | T17-10 |
| H-17 | Reference to another table's rows without a foreign key, or a foreign-key action that can never succeed | The sample application: a cleanup missed a table that no foreign key reaches. A check for foreign-key actions that can never succeed | 5 | Pattern match | L2 | T17-02 |
| H-18 | Data model in the code that differs from the database schema, such as in nullability, or a mapping to a table that does not exist | The sample application: the model said nullable where the schema said `NOT NULL` | 5 | Specification comparison | L3 | T17-03 |
| H-19 | Migration changed after it was applied, a migration that cannot run twice, or a migration with an unstated prerequisite | The sample application: a migration once applied is never edited. A migration could not be applied twice | 5 | Change analysis | L2 | T17-04 |
| H-20 | Changing endpoint without the audit event that its sibling endpoints emit | The sample application: a guard for audit coverage on each changing endpoint, and a review of 131 endpoints | 9 | Outlier check | L3 | T09-11 |
| H-21 | Assertion that never runs, such as one in a callback that the test does not await, or in a branch that the test never takes | `theme`: an assertion that never runs is a different fault from one that cannot fail | 10 | Pattern match | L2 | T10-09 |
| H-22 | Document that recommends a package version that does not exist, or that teaches an interface that the code removed | `theme`: a recommended driver.js version had never existed. The published reference taught removed globals | 10 | Advisory lookup, specification comparison | L2 | T10-10 |
| H-23 | Date and time code that mixes zone-aware and naive values | The sample application: a comparison of zone-aware and naive date values, and calls to `datetime.utcnow()` | 11 | Pattern match | L1 | T11-09 |
| H-24 | Generated file that differs from what its generator produces from the current source | `theme`: a generated file had lost the exports that the published types need. The sample application: generated SQL drifted from its source | 7 | Regenerate and compare | L3 | T07-06 |
| H-25 | Operations script that takes its target environment from an inherited variable, or that reports success on an empty target | The sample application: scripts take the environment as their first argument. A verification reported success on an empty database | 2 | Pattern match | L3. Partly checkable | Dropped |
| H-26 | Apple application bundle without the privacy manifest or the export-compliance declaration that the store requires | `rapid`: bundle privacy manifests, and declare the encryption exemption | 2 | File presence check | L2. Swift is tier 3, so step 2 decides | Dropped |
| H-27 | Accessibility defect, such as text contrast below WCAG AA, motion without a reduced-motion setting, or a disabled control that assistive technology cannot detect | `theme`: contrast pairs below WCAG AA, chart animation without a reduced-motion setting, and 16 components that dim a disabled control without saying so | None | Runtime probe | L1 | T18-01 to T18-03 |

### New methods

Three issues need a method that the method table does not have:

| Method | What it does | Issues |
|---|---|---|
| Database consistency query | Runs read-only queries against a copy or a staging database. Finds rows that break a rule, such as disagreeing stores or orphaned rows | H-16, and parts of H-04 and H-17 |
| Change analysis | Compares the files in a range of commits. Finds a change that the rule forbids, such as an edit to an applied migration | H-19 |
| Regenerate and compare | Runs the target's generator in a copy outside the target and compares the output with the committed file | H-24 |

Change analysis and regenerate-and-compare can fit inside existing methods. Research step 3 decides.

### New categories

- Data integrity. H-15 to H-19 form one group: transactions, stores that disagree, foreign keys, model drift, and migrations. The sample application's history holds more of these fixes than of any other group except tenant isolation. A new category 17 would hold them, with T05-07 and T16-06.
- Accessibility. H-27 fits no category. ForePass covers security, quality, and reliability. Accessibility is a quality concern, but no earlier decision placed it in scope.

The user accepted both categories (HD10, HD11). Draft 3 added them as categories 17 and 18.

### A lesson for ForePass itself

The `theme` history records gates that could not fail and counts that measured the wrong files. The brief already requires a fixture case that each rule must detect. The history shows that each rule also needs a clean case that it must not report, and a test that the rule can fail.

### Decisions on the history check

The user made these decisions on 8 December 2026. They take precedence over the tables above.

| # | Decision |
|---|---|
| HD1 | Draft 3 adds H-01 to H-24 with the changes below, and H-28 to H-32. H-25 and H-26 are dropped |
| HD2 | Each rule must work in an unknown codebase. It uses the outlier check, framework knowledge of common frameworks, or a section of the target configuration. An issue that none of the three can detect is not a static rule |
| HD3 | H-13 is a universal check, on by default. The table below sets its severity |
| HD4 | H-04 moves to category 14. The code track reads the migration files. The cloud track queries the database for an application role that owns the tables or has the `BYPASSRLS` attribute |
| HD5 | H-16 becomes a mechanism, not a rule. The target configuration can supply read-only invariant queries. ForePass runs them against a staging or copy database. This is the method "Database consistency query" |
| HD6 | H-06 merges into T01-33. The signal is a permission string in a check that no seed, migration, enumeration, or configuration file defines |
| HD7 | H-19 covers only a commit that changes an existing migration file. It drops "cannot run twice" and "unstated prerequisite" |
| HD8 | H-02 covers any third-party resource fetched at run time or build time without an exact version or an integrity hash. This includes CDN scripts, `curl` piped to a shell, and `ADD` with a URL in a Dockerfile |
| HD9 | H-03 reports a dependency whose license the target configuration does not allow, or a dependency missing from the target's notices file. Without a license list, ForePass reports an informational inventory |
| HD10 | Category 17, "Data integrity", holds H-15, H-17, H-18, H-19, H-28 to H-32, the invariant queries of HD5, T05-07, T16-06, T04-07, T04-08, and T04-12 |
| HD11 | Category 18, "Accessibility", holds H-27 and the rows that Draft 3 derives from the tools below |
| HD12 | Category 18 is on by default for a target with a web front end, and off otherwise. Accessibility failures carry legal risk in many markets, as security failures do |

The generic signals for the other new issues:

| # | Generic signal |
|---|---|
| H-05 | A function that reads an entity type but skips a check that most other readers of that type call first. The outlier check compares the calls before the data access |
| H-15 | One request handler reaches two or more commits outside a shared transaction, such as two calls to `SaveChanges` or `session.commit()`. Medium severity, because some separate commits are intended |
| H-17 | A column whose name and type match another table's key, without a foreign key. A foreign-key action that cannot succeed, such as `ON DELETE SET NULL` on a `NOT NULL` column. Polymorphic references are the known exception |
| H-18 | The framework's own drift check fails in a copy of the target: `dotnet ef migrations has-pending-model-changes`, `manage.py makemigrations --check`, `alembic check`, or `prisma migrate diff` |

The user discussed the signals above. The agent proposes the signals below. The user accepted these rows without discussing each one, so Draft 3 must present them for review:

| # | Proposed generic signal | Passes HD2 |
|---|---|---|
| H-01 | A `message` listener that uses the event data before it checks `event.origin`, or a `postMessage` call with the target origin `*` | Yes. The browser interface is standard |
| H-07 | The authorization matrix requests an object of another tenant and an identifier that does not exist. A difference in status or body is a finding | Yes |
| H-08 | A client in an identity-provider export, such as a Keycloak realm export, that permits more grant types, redirect addresses, or scopes than its siblings | Partly. Only for supported identity providers |
| H-09 | A long-lived service that receives a request-scoped service, such as a singleton that depends on a scoped service in ASP.NET Core or Spring | Yes, for frameworks with known lifetimes |
| H-10 | An in-memory collection or cache used as a replay guard or a rate-limit counter. The deployment files run the service on more than one instance | Partly. It needs the instance count from the deployment files or the target configuration |
| H-11 | A response from an asynchronous request written to shared state without a check that the request is still the latest | Partly. The signal is noisy |
| H-12 | An acquired resource without its release in the matching destroy or dispose path, such as `setInterval` without `clearInterval` | Yes |
| H-14 | An error handler that maps a broad exception type to a 4xx status | Yes |
| H-20 | A changing endpoint without the audit call that most sibling endpoints make. The same outlier shape as H-05 | Yes |
| H-21 | An assertion in a callback that the test does not await, in a conditional branch, or in a loop over a possibly empty collection | Yes |
| H-22 | A document names a package version that the registry does not list, or an interface name that the code does not export | Yes |
| H-23 | A comparison of zone-aware and naive date values, or a deprecated naive UTC call. Ruff and other linters have such rules | Yes |
| H-24 | The target configuration names the generator command and its output files. Without that section, the check does not run | Partly. It needs target configuration |

### Severity of hidden failures (H-13)

The test is whether the caller can tell that the operation failed. Logging the error does not lower the severity when the caller receives substitute data.

| Pattern | Finding |
|---|---|
| Catch, log, and rethrow or wrap the error | None |
| Catch, log, and return an error result, such as an error response | None |
| Catch, log, and return substitute data, such as an empty list, `null`, or a default object | Medium. High when the substitute reaches a write |
| Catch, log, and continue, where the function returns nothing and the protected call is a side effect, such as telemetry | Low |
| Catch and discard without a log | Medium. High when the substitute reaches a write |

An intentional best-effort case needs a suppression that states the reason. T12-03 reports each new suppression, so the case stays visible in review. The sample application has such a case by design: its session bookkeeping may fail without stopping a sign-in.

### Concurrent edits

The user added this topic to category 17. Three strategies are legitimate:

| Strategy | Mechanism |
|---|---|
| Optimistic control | Each write states the version it read. An ETag with `If-Match` in HTTP, or a version column such as `rowversion`, `@Version`, or `lock_version` |
| Transactional control | `SELECT ... FOR UPDATE`, or an isolation level that blocks a lost update |
| User-initiated overwrite | After a conflict, the user chooses to replace the other change, as a separate action |

The defect is a write path that uses none of them, or one that claims a strategy but does not apply it. ForePass does not choose a strategy for the target.

| # | Issue | Generic signal | Method | Level |
|---|---|---|---|---|
| H-28 | Update that does not require the version that the client read | `PUT`, `PATCH`, or `DELETE` on a resource whose `GET` returns an ETag, but `If-Match` is optional or ignored. Or a version field in the request that never reaches the check. A probe expects `428` without `If-Match` and `412` with an old one | Specification lint, data-flow analysis, runtime probe | L2 |
| H-29 | Conflict resolved by silent overwrite | Code catches a concurrency exception, reloads, and reapplies the client's change | Pattern match | L2 |
| H-30 | User-initiated overwrite that is not a separate, recorded action | A flag that skips the conflict check without an audit event, or that a client can set without a user's choice | Outlier check | L3 |
| H-31 | Read-modify-write in a transaction without a lock, a version check, or a strong enough isolation level | A read and an update of the same row in one transaction, without `FOR UPDATE` or a version condition | Pattern match | L3. Partly checkable |
| H-32 | ETag that does not change on every write | An ETag built from a coarse timestamp or from only some fields. A probe makes two fast writes and compares the ETags | Pattern match, runtime probe | L3 |

The probes for H-28 and H-32 make writes, so they run only in the profile `read-write`.

### Accessibility tools

Research step 3 examines these tools for category 18. The licenses are to be confirmed in step 3.

| Tool | What it checks | Track |
|---|---|---|
| Lighthouse | A page audit. Its accessibility audit uses axe-core. Its performance audit can feed category 8 | Live |
| axe-core, through Playwright | Automated WCAG rules, also on pages behind a sign-in | Live |
| Pa11y | A command-line runner for axe-core and HTML_CodeSniffer | Live |
| IBM Equal Access Checker | A second rule engine | Live |
| eslint-plugin-jsx-a11y, and the Angular and Vue template rules | Static rules in source code | Code |
| Accessibility Test Framework for Android, and the XCTest accessibility audit | Native mobile applications | Code |

Automated tools cannot judge many WCAG criteria, such as whether alternative text is meaningful. A clean accessibility run is weak evidence. The report must not present it as a pass.

### What no row covers

The check found fixes that no static rule can check, such as these:

- Product decisions, such as who owns a folder and what the Trash shows.
- Retention periods that a regulation sets.
- Most user-interface fixes, which the filter removed.

## Not covered

This step did not read these guides. Research step 2 confirms which of them apply to the tiers:

- Tier 2 and tier 3 language guides: `html/`, `css/`, `scss/`, `java/`, `go/`, `swift/`, `rust/`
- `shell/SHELL.md`. The root operation scripts of a target are shell scripts, so step 2 must decide its tier
- Frontend and user-interface guides: `frontend/`, `UI_UX.md`, `UI_UX_COMPONENTS.md`
- Other target guides: `saas/`, `sdk/`, `apps/`, `apps-script/`, `google-workspace/`, `browser-extensions/`, `website/`, `static-assets/`
- `GOF_PATTERNS.md`, `backend/DISTRIBUTED_SYSTEMS_COMPENDIUM.md`, `RESTABLE_RESOURCES.md`, `MIGRATIONS.md`, `LLM_TECHNIQUES.md`, `NON_LLM_AIML_TECHNIQUES.md`, `KNOWLEDGE_ARCHITECTURE.md`, `PROJECT_SCAFFOLDING.md`, `LCV_DESIGN.md`
- The full text of `ACCESS_CONTROL.md` and `DELETION.md`. Only their checklists were read
- The code examples inside the language guides

This step did not test any tool. Each L1 entry is an expectation, not a measured result. This step did not measure false positives, which the brief lists as an unknown.

## Sources

- `specs/design-brief.md`, Draft 3, with the decisions of 10 November 2026
- The guides listed in the section "Scope and sources", at forepass commit `8147e30`
- `scripts/metrics/src/` and `scripts/repo_index_lib.py`, at forepass commit `8147e30`
- MITRE Common Weakness Enumeration: https://cwe.mitre.org/
- OWASP Top 10 for Large Language Model Applications, 2025: https://genai.owasp.org/llm-top-10/
- OWASP API Security Top 10, 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/

<!-- monomark:reading-data:start -->
## Monoleaf reading notes

Auto-generated by Monoleaf. Each export replaces this section.

### Annotation 1 (yellow)

**Section:** ForePass research step 1: taxonomy › Methods and levels

**Source lines:** 72–78

**Highlighted text:**

> Advisory lookup

**Comment:**

One problem I discovered is that sometimes packages embed other packages\. So not everything comes from a discoverable package\.json file or some other file\. This seems to happen more often in the NPM world\. 

### Annotation 2 (yellow)

**Section:** ForePass research step 1: taxonomy › Methods and levels

**Source lines:** 72–78

**Highlighted text:**

> Clone detection

**Comment:**

How would you distinguish two functions that might differ only slightly in functionality but could be simplified with the addition of parameters? For example, consider a function like Math\.Mean\. This might implement an iteration over a sequence\. The same iteration is then implemented in Math\.Min and Math\.Max and Math\.Median all of which could simply be an iterator with a lambda parameter?

### Annotation 3 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 1: code security

**Source lines:** 107–128

**Highlighted text:**

> Secret in source code or in a committed configuration file

**Comment:**

I think there are open source tools from AWS and even GitHub to do this?

### Annotation 4 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 1: code security

**Source lines:** 107–128

**Highlighted text:**

> Weak cryptography: MD5 or SHA\-1 for passwords, ECB mode, or a fixed initialization vector

**Comment:**

Given recent discoveries, enforcing the use of safe PQC \(post quantum cryptography\) might be good here\. 

### Annotation 5 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 1: code security

**Source lines:** 105

**Highlighted text:**

> Category 1: code security

**Comment:**

This looks a bit skewed to frontend security\. What other backend issues might we find? Example: a file potentially uploaded by a user is read in by the backend\. Could lead to zip\-bombs\. Attempting to mine content in a file such as a PDF could lead to macro execution on the backend?

### Annotation 6 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 2: supply chain and system security

**Source lines:** 132–144

**Highlighted text:**

> Debug mode or developer settings turned on in a production configuration file

**Comment:**

You could also imagine secrets in configuration files such as appSettings\.json\.

### Annotation 7 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 3: AI\-specific security

**Source lines:** 152–162

**Highlighted text:**

> Model file or dataset loaded from an unpinned source, or in an unsafe format such as pickle

**Comment:**

Or data loaded without limits\. Example: a 100GiB data file loaded from some location which could end up starving servers of memory, slow downs, threads, etc\.

### Annotation 8 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 6: maintainability

**Source lines:** 196–204

**Highlighted text:**

> jscpd

**Comment:**

That looks Javascript specific\. What about backends like those written in Java, C\# or Golang or even Python?

### Annotation 9 (yellow)

**Section:** ForePass research step 1: taxonomy › Known issues by category › Category 14: cloud posture

**Source lines:** 306

**Highlighted text:**

> Prowler has fewer checks for GCP than for AWS\. One count lists 79 checks for GCP and 576 for AWS\. Research step 3 must name the Prowler check for each GCP row above, or mark the row as a gap\.

**Comment:**

Would it be ok for us to "port" any missing checks that Prowler has for AWS but not GCP to GCP as a separate thread of work?

### Annotation 10 (yellow)

**Section:** ForePass research step 1: taxonomy › Cross\-track issues

**Source lines:** 323–330

**Highlighted text:**

> The code declares an authorization attribute, but production serves the operation without a token

**Comment:**

Is it just token? What about situations where production takes a role but never validates that role?

### Annotation 11 (yellow)

**Highlighted text:**

> Style and construction

**Comment:**

Style is an interestring problem? For example, number of spaces, spaces vs tabs, type of bracing style, type of naming are person, team or enterprise dependent\. Can we make those configurable vs hard coded?

### Annotation 12 (yellow)

**Section:** ForePass research step 1: taxonomy › Not covered

**Source lines:** 728–735

**Highlighted text:**

> The full text of ACCESS\_CONTROL\.md and DELETION\.md\. Only their checklists were read

**Comment:**

It might be good to include things like: 1\) soft deletion vs\. hard, 2\) audit hash chaining vs simple logging 3\) anonymization or one\-way hasing of sensitive data in logs, 4\) proper co\-editing vs\. overwrite modes, 5\) incorrect caching models \(cahing without invalidation support\) 6\) incorrect casing behavior or inconsistent casing behavior 7\) use of the wrong type of lock 8\) cloud design patterns and more\.

<!-- monomark:reading-data:end -->
