<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 55d03efd-f2e9-4df1-a051-8dda62f44f71
Created: 2026
-->

<!-- AGENT: Research step 6 output. It holds the approved plan, what each of the six phases taught, and the effects on ForePass. The step was accepted on 10 December 2026. A sample application and its identity provider were the sample target. This file keeps only what holds for any target. Results about the sample went to the sample's own team. -->

# ForePass research step 6: live and cloud tracks

- Status: Draft 1, with results of all six phases, accepted on 10 December 2026, with all questions answered
- Date: 9 December 2026
- Research step: 6 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, the brief's section "Rules for production safety", `specs/research/01-taxonomy.md` categories 13 to 15, and `specs/research/03-tool-survey.md`
- Next step: research step 7, `07-ai-exploration.md`. It starts after the user accepts this document

## Purpose

Step 6 studies the live track and the cloud track. The live track sends requests to a deployed service from outside, as an attacker does. The cloud track reads cloud settings through the provider's interfaces.

A deployed sample application was the sample, as its code was in steps 4 and 5. It runs on Cloud Run behind a CDN, with an identity provider as a second service. Nothing in the plan depends on the sample. Each phase takes its inputs from the target configuration, and the section "Inputs for any target" lists them.

The step uses only the read-only profile. The decisions of 10 November 2026 renamed the brief's profile `safe` to `read-only`. Every rule of the brief's section "Rules for production safety" applies.

This file records methods, tool behavior, and lessons. The results about the sample's own hosts, settings, and defects went to the sample's team, and this file does not repeat them.

## Inputs for any target

ForePass never chooses a live host or a cloud account. The user lists them in the target configuration. ForePass can propose candidates from the target's own files, and the user confirms each one.

| Input | Where ForePass can find candidates | If the target has none |
|---|---|---|
| Hosts, and the environment of each | Host names in documentation, deploy scripts, infrastructure code, CORS lists, and redirect settings | The live track does not run |
| The API description | An OpenAPI or Swagger file in the repository, or a path such as `/openapi.json` on a host in scope | Phase 5 does not run, and the report states the gap |
| The cloud provider and account | Infrastructure code, deploy scripts, and CLI calls such as `gcloud` or `aws` | The cloud track does not run |
| The credential method | The user's choice, from the methods for that provider | The cloud track does not run |
| Request rates | ForePass defaults, which the user may lower | The defaults apply |

The proposal of candidates is static. It reads files and makes no request. Step 6 tested it on the sample by comparing the candidates with the user's answer to Q1.

The cloud track uses Prowler, which also covers AWS, Azure, and Kubernetes. Step 6 tests GCP only, because the sample runs on GCP. The report of step 6 states that limit.

## Proposing the scope from the target's files

The agent read where each host name appears in the sample's files. The context changed what each name was:

| Kind of name | What the files said | Proposed |
|---|---|---|
| The apex and `www` | Marketing pages only | In scope, production |
| The production application | Deploy and smoke-test scripts use it | In scope, production |
| The development application | Smoke-test scripts and documentation use it | In scope, development |
| The identity provider | Its realm and its sign-in pages | In scope, production. The spider stays on public pages |
| The static asset server | Shared libraries and components, named in thousands of lines | In scope, production |
| Names from plans | Plans, requirements, and bug reports. Some are "added when the work begins" | Only if it resolves |
| A test e-mail domain | Not a host. Its documentation calls it a domain "reserved exclusively for testing" | Out of scope |
| The direct Cloud Run addresses | A backup deploy file. They skip the CDN | In scope, production. Phase 2 and phase 3 only |

Two lessons apply to any target:

- A host name in a file is not always a host. A name can be an e-mail domain. ForePass must read the context of each name and mark its guess, and the user confirms.
- Names in plans may never have been deployed. Phase 1 resolves each candidate in DNS, and the user confirms only names that resolve.

Every host in scope gets the read-only profile in this step, including development hosts.

The cloud scope was one GCP project, named in a monitoring script of the sample. The user confirmed it on 10 December 2026.

## Plan

Each phase starts only after the previous one ends. The agent reports the results of phase 1 before phase 2 contacts any host.

| Phase | Tool | What it sends | Limit |
|---|---|---|---|
| 1. Discovery | subfinder, passive sources only | Queries to public sources such as certificate logs. No request reaches the target | One run |
| 2. Transport | testssl.sh | TLS handshakes to port 443 of each host in scope | One host at a time |
| 3. Headers, cookies, and errors | ZAP baseline scan | `GET` requests from a spider, without a login. Passive rules only. Paths that look like logout or delete are excluded | 2 minutes of spidering for each host |
| 4. Exposure | Nuclei, with an approved list of templates | `GET` requests for exposed files, documentation pages, and administration panels | 2 requests each second, one at a time |
| 5. Operations without a token | A small script, which reads any OpenAPI 3 description | `GET` requests to each operation in the description, with no token | 1 request each second |
| 6. Cloud posture | Prowler, GCP provider | Read calls to the GCP interfaces | Prowler's defaults |

Phase 5 is the first column of the brief's authorization matrix. The columns with a low-privilege token and a token from another tenant need synthetic test tenants. They wait for the build phase.

Every request batch is logged with its time and the source address, as the brief requires. The log stays with the run, outside this repository.

Each tool runs in a container as a user that is not root, with no added privileges and a read-only root file system. These containers need network access to reach the targets. That is the per-tool network setting that the user decided on 9 December 2026.

## Images and files for approval

| Item | Version | Built or published | Digest | Provenance |
|---|---|---|---|---|
| `projectdiscovery/subfinder` | v2.17.0 | 8 October 2026 | `sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf` | Build attestations |
| `drwetter/testssl.sh` | 3.2 | 27 November 2026 | `sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82` | None. It is built for amd64 only, so it runs under emulation on this machine |
| `ghcr.io/zaproxy/zaproxy` | 2.17.1 | 29 November 2026 | `sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c` | None. It runs as the user `zap` |
| `projectdiscovery/nuclei` | v3.11.1 | 8 August 2026 | `sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` | None |
| `projectdiscovery/nuclei-templates` | v10.5.3 | 27 November 2026 | A Git tag, recorded by commit | MIT |
| `prowlercloud/prowler` | 5.53.0 | 27 November 2026 | `sha256:33c2e70cd610aa02d74df35f1db22f9e1f92d2a457599f01423e7ecd965a16dc` | Build attestations. It runs as user 1000 |

Three versions differ from the newest:

- testssl.sh moved its image to `ghcr.io/testssl/testssl.sh`, and that tag was rebuilt on 8 December 2026. The older image passes the seven-day rule.
- Prowler 5.54.0 and 5.55.0 are less than seven days old.
- The Steampipe image was last built in March 2024. This is a correction to step 3, which selected Steampipe. Step 6 leaves it out of the first runs, because Prowler covers categories 14 and 15. The follow-up below brings Steampipe back as a release binary.

## Credentials for the cloud track

The brief requires short-lived, read-only credentials and no stored key. On this machine there are two ways:

1. The user signs in with `gcloud auth application-default login`. The agent mounts the credential file read-only into the Prowler container. The user's account must have read roles only for the run, such as `roles/viewer` and `roles/iam.securityReviewer`.
2. The user creates a service account with those two roles, and the agent impersonates it with a token that lasts one hour. No key file exists.

The second way matches the brief better. The first is quicker.

## What step 6 measures

These measures apply to any target. The sample supplies the numbers.

- For each phase: the requests sent, the time taken, and the findings, sorted into true, false, and not yet known.
- For each tool: the settings it needed that a user must supply, and the settings ForePass can propose.
- The steps that needed a person's judgment. Each one is a point where a ForePass run must stop and ask, or must skip.
- Any sign that a phase affected the service, such as errors, rate limits, or slower responses.

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Which hosts are in scope, and which of them are production? | The user decides. Every host in scope gets the read-only profile |
| Q2 | Is the project from the monitoring script the cloud project, and which way of providing credentials do you choose? | Way 2, impersonation with a one-hour token |
| Q3 | Do you approve the five images and the Nuclei templates release? | Yes |
| Q4 | Do the columns of the authorization matrix that need tokens wait for the build phase? | Yes |

## Answers on 10 December 2026

The user approved the plan and asked that it hold for any target. The section "Inputs for any target" answers that.

- Q1: the user asked for an explanation. The agent rewrote the scope table from the context of each name. The user then set the scope: the identity provider, the application, the static asset server, and the direct Cloud Run addresses. All are production. The other names did not exist yet or were out of scope.

The proposal from the sample's files found every host in the user's scope and both Cloud Run addresses. It also proposed eight names that do not exist or are out of scope.
- Q2: yes. The credential is a one-hour token for a service account with read roles.
- Q3: yes. The five images and Nuclei templates v10.5.3 are approved.
- Q4: yes. The columns of the authorization matrix that need tokens wait for the build phase.

## Phase 1, discovery

The phase ran on 10 December 2026, in about one minute. `06-experiments/phase1-discovery.sh` repeats it for any domain. subfinder ran as user 65534 with a read-only root file system. Its requests went to public sources and public DNS resolvers. No request reached a host of the target.

subfinder found six names. Each resolved to the CDN. Three of them were outside the user's scope, and two of those were in none of the sample's files. A random name did not resolve, so the zone had no wildcard record.

Three results apply to any target:

- Passive discovery finds names that neither the target's files nor the user know. A name that resolves but that the user does not know is a finding of category 13 in its own right. ForePass reports it and does not test it until the user adds it to the scope.
- When the DNS records point to a CDN, the CDN hides the origin. A direct platform address, such as a Cloud Run address, reaches the origin. Phases 2 and 3 test both paths, because a CDN can add or remove headers.
- A proxied name that answers 525, 521, or 522 is a finding of category 13. Its record points to an origin that is gone or broken. If that origin is an address that the target no longer holds, someone else could take it. ForePass sends one `GET` to each discovered name that the user adds to the scope, to check this.

## Phase 2, transport

The phase ran on 10 December 2026, in about ten minutes. `06-experiments/phase2-transport.sh` repeats it for any list of hosts. testssl.sh 3.2 ran as the image's own user, 1000, because the script lives in that user's home folder. It checked protocols, cipher groups, forward secrecy, server preferences, and the certificate, with one address for each host. It took about 95 seconds for each host under amd64 emulation. The vulnerability probes were left out.

testssl.sh reported 144 items at the levels LOW and MEDIUM. Most came from a few settings at the CDN, such as the minimum TLS version and the cipher suites. A part came from the cloud platform's shared front end, which the target cannot change. Every host also had one WARN about the tool's own OpenSSL build. It is not a finding.

Four results apply to any target:

- Group findings by root cause. 108 of the 144 items came from three settings.
- Label who can act. A finding that only the platform can fix belongs in a separate list.
- A fixed limit for certificate expiry is wrong for short-lived certificates. testssl.sh warned on a 90-day certificate with 57 days left, which the CDN renews by itself. The limit must scale with the certificate's lifetime, such as one third of it.
- A missing CAA record is worth a low finding on any target.

## Phase 3, headers, cookies, and errors

The phase ran on 10 December 2026, in about two minutes. `06-experiments/phase3-headers.sh` repeats it for any list of hosts. ZAP 2.17.1 ran its spider and its passive rules through an automation plan, as the image's own user, 1000. The spider submitted no form and skipped paths that look like logout or delete. No active rule ran.

Each host took under 20 seconds. The spider found 4 to 88 URLs on each host and stopped before the limit of 2 minutes. The application builds most pages with script, so a spider that follows links sees only part of it. ZAP's report does not count the requests it sent. ForePass must count them itself, for the request log.

ZAP reported 58 alert types over six hosts, with 313 instances. 43 types are at the levels Medium and Low. They came from about eight causes. Most were headers that the application sets, settings at the CDN, or cookies and pages of the CDN itself.

Six results apply to any target:

- Group by server and by setting. 43 alert types came from about eight causes.
- Check the HSTS preload list before a missing HSTS header is reported. Some top-level domains, such as `.app` and `.dev`, are preloaded as a whole. ZAP reported a missing HSTS header on Cloud Run addresses, which are under `.app`.
- Know the target's domains. ZAP calls the target's own static asset server a cross-domain source. The scope lists the target's domains, and the report lowers the level of such alerts.
- Compare the edge with the origin. A control at the CDN, such as an access gate or HSTS, does not protect a direct address of the origin. For each service behind a CDN or an access gate, ForePass compares a protected path through the edge with the same path at the origin. A difference is a finding of category 13.
- Link the live track to the code track. A header name in a live finding leads to the code that sets it and to the target's own rule.
- A spider that follows links does not cover a script-driven application. The report states the share of known routes that the spider reached. The routes come from the map pre-pass.

## Discovery in the cloud account

The agent listed the project's Cloud Run services as a read-only service account, through impersonation. This was one read call to the GCP interfaces. It listed the project's services, and the user confirmed which of them were in scope.

Passive discovery cannot see Cloud Run addresses, because they live under Google's domain. Only the cloud account lists them.

### Credentials for an edge gate

The sample's own smoke test reaches past its access gate with a service token from two environment variables. The user asked for the same setting in ForePass. The agent proposed these rules, for any target and any edge gate:

- The target configuration names an edge credential for each host that needs one. It names the kind, such as a Cloudflare Access service token, and the environment variables that hold its parts. It never holds a value.
- ForePass reads the values at run time and gives them only to the containers of tools that contact that host. It writes them to a file on the container's tmpfs, not to its environment or its command line.
- No log, report, or request record holds a value. Request records note that an edge credential was used.
- An edge credential only passes the edge gate. It is not a login to the application, and it does not change the profile. The read-only profile still sends only `GET` requests.
- With an edge credential, ForePass tests the same paths through the edge and at the origin, so it can show where the gate applies.

### HSTS and preload

A plain HSTS header on a subdomain needs neither the apex nor `www`. Only HSTS preload needs `includeSubDomains` and the apex. The user agreed that ForePass reports a missing header on each host, and treats preload as a separate, optional item.

### Lessons for any target

- Run the cloud listing of public services before the live phases. The cloud track adds addresses that passive discovery cannot see, and the user confirms each one.
- A system can span several repositories. The scope can name more than one, and the map pre-pass reads each.
- For each service behind a CDN or an access gate, compare a protected path through the edge with the same path at the origin.

### Answers on the edge gate and the scope

The user answered on 10 December 2026:

- The comparison of the edge with the origin is a check that ForePass runs on every cloud service behind a CDN or an access gate.
- The user agreed with the points on HSTS.
- An edge credential is a setting that the user gives for specific hosts or domains, when they need it. Phase 4 ran without one.

## Preparation of phase 4, exposure

`06-experiments/phase4-select-templates.py` selects the templates that the read-only profile permits, from any checkout of nuclei-templates. It reads three folders: `http/exposures`, `http/exposed-panels`, and `http/misconfiguration`. It keeps a template only when the template sends plain `GET` requests to the target. It leaves out a template with another method, a request body, a payload list, fuzzing, an out-of-band callback, a request to another host, a flow script, another protocol, or an intrusive tag. The rules read lines, not YAML, and leave a template out when in doubt.

The other folders stay out. `cves` and `vulnerabilities` send exploit attempts, `default-logins` and `token-spray` try credentials, and `osint` contacts third-party sites.

On nuclei-templates v10.5.3, commit `06e2a782a9a17331248f1d5b970e155b825213df`, the filter kept 3,095 templates and left out 206:

| Folder | Kept |
|---|---|
| `http/exposures` | 670 |
| `http/exposed-panels` | 1,572 |
| `http/misconfiguration` | 853 |

| Reason for leaving out | Templates |
|---|---|
| Payload list | 59 |
| Raw request with another method | 51 |
| Flow script | 43 |
| Intrusive tag | 38 |
| Out-of-band callback | 6 |
| Request body | 4 |

## Phase 4, exposure

The user limited phase 4 to three hosts. The phase ran on 10 December 2026, in about 77 minutes. `06-experiments/phase4-exposure.sh` repeats it for any list of hosts. Nuclei v3.11.1 ran as user 65534 with one connection, at most 2 requests each second, no retries, and no out-of-band callbacks.

Nuclei merged the 3,095 templates into 2,979 requests for each host. It sent 2,989 requests to each host, with 14 errors on each. Each run took about 26 minutes, a little longer than the estimate of 22. All 12 results had the level "info", and each was true. They were missing hardening headers and a cookie setting of the CDN.

No template matched an administration panel. The selected list holds Keycloak templates, such as `keycloak-admin-panel` and `keycloak-openid-config`. Nuclei does not follow redirects by default, so a template does not match a console that sits behind a redirect.

Three results apply to any target:

- The list from the read-only filter was precise. It reported nothing false in about 9,000 requests.
- Nuclei does not compare the edge with the origin. That comparison must be ForePass's own check.
- The cost is about 3,000 requests and 26 minutes for each host at 2 requests each second. ForePass should run the panel templates only when the map pre-pass or a fingerprint names a product, and run the exposure and misconfiguration templates on every host.

### A gap in the template filter

The filter left out `http/exposures/apis/swagger-api.yaml`, because it has a payload list. That list holds only paths, such as `/swagger/v1/swagger.json`, for `GET` requests. 59 templates were left out for a payload list, and some of them may be as harmless. The filter must accept a payload list when every request is a `GET` and the payloads fill only the path.

## Middleware order and the API description

Phase 5 reads the target's API description. In a framework with a middleware pipeline, a guard registered after a handler that ends the pipeline never runs for that handler's paths. ASP.NET runs middleware in the order of registration. A documentation handler such as NSwag's answers its own path and ends the pipeline.

Two results apply to any target:

- A check of middleware order applies to every framework with a pipeline, such as ASP.NET, Express, and Spring. A guard that a handler before it can bypass is a finding of the code track. The live track can confirm such a finding with one request.
- An API description is the input of phase 5. When the target serves it, ForePass records whether it needs a login, and compares that with the target's intent.

## Phase 5, operations without a token

The phase ran on 10 December 2026, in about three minutes, on one host. `06-experiments/phase5-operations.py` repeats it for any OpenAPI 3 description and any host. It ran in the approved `python:3.13-slim` image as user 65534, at 1 request each second. It sent the 165 `GET` operations of the description, with no token and no cookie, and followed no redirect. It filled path and required query parameters with fixed values by type.

| Answer | Operations |
|---|---|
| 401 | 154 |
| 200 | 7 |
| 400 | 2 |
| 404 | 1 |
| 405 | 1 |

The routes that answered 200 were public by design, such as the sign-in configuration and the resource metadata that RFC 9728 defines as public. No operation answered with a server error or with data that needs a login.

Four results apply to any target:

- The document declared no security on any operation. ForePass cannot learn from it which operations are meant to be public. The link stage must read the framework's own markers, such as `[AllowAnonymous]` or a list of public paths. Some targets use neither, and their controllers check the session themselves. A target configuration can list the routes that are public by design.
- A version route that names the exact production commit is a low finding, worth reporting.
- An API description is the cheapest map of a live service. 165 requests in about three minutes covered every read operation, where a spider reached a few dozen pages.
- `POST`, `PUT`, `PATCH`, and `DELETE` operations wait for the read-write profile, and the columns of the matrix that need tokens wait for the build phase.

## Phase 6, cloud posture

The phase ran on 10 December 2026, in about one minute. `06-experiments/phase6-cloud.sh` repeats it for any GCP project and any read-only service account. The host minted a one-hour access token for the read-only account by impersonation. The container received only that token, through `CLOUDSDK_AUTH_ACCESS_TOKEN` in an environment file that only the user can read. It never saw the user's own credentials or a key file. Prowler 5.53.0 ran as user 1000.

Prowler ran 118 checks in 55 seconds and reported 62 results: 30 passed and 32 failed. Those 62 results came from 20 checks. The other 98 checks reported nothing. Draft 1 first said that 56 checks were silent. That number subtracted results from checks, and was wrong.

### What Prowler could not see

- The Cloud Resource Manager API was off in the project. Without it, no one can read the project's IAM policy through the API. Prowler gave no warning, and its 6 checks of project bindings and audit settings reported nothing. A later `gcloud` call failed with `SERVICE_DISABLED` for the same reason.
- Prowler 5.53.0 has no checks for Cloud Run. Its GCP services are Compute Engine, Cloud SQL, Cloud Storage, IAM, logging, and 17 others. The ingress setting of each service came from the agent's own `gcloud run services list`.

`gcloud` offered to turn on the API and retry. The command ran without input, so the answer was no. The read-only account has no permission to turn on an API.

### What Prowler's results showed about Prowler

- Most failures were controls of the CIS benchmark, such as log-based metrics and alerts, and automatic rotation of secrets. Secret Manager cannot rotate a secret from another system by itself, so those results are low.
- Prowler rated Access Approval as High. Access Approval needs a support plan or Assured Workloads, so it does not apply to most small projects.
- Prowler's check for service accounts unused for 180 days can be wrong. It can call an account unused while a running service uses it. It failed the read-only account with the detail "was used over the last 180 days". The status and the detail contradict each other.

### A runtime account's reach

Prowler's check `iam_sa_no_administrative_privileges` looks only for owner, editor, and admin roles. Read access to every secret, such as `roles/secretmanager.secretAccessor` granted on the whole project, is not an admin role. No Prowler check covers it.

When two services run as one account, each can read the other's secrets. The default compute account is the common case, because a service runs as it when no account is named. ForePass needs its own check of each runtime account's reach, by service.

### Second run, with the Cloud Resource Manager API on

The user turned on the API on 10 December 2026, at the agent's request. The phase ran again with the same script, image, and account.

Prowler reported 68 results from 26 checks: 33 passed and 35 failed. Every result of the first run came back the same. The API added 6 checks, of audit logs, VPC Service Controls, and separation of duties. Prowler still had no check of a runtime account's reach.

The 92 checks that stayed silent had nothing to check. A listing of the enabled APIs and one bucket listing, both as the read-only account, showed why. The project did not use the services that those checks read.

Prowler does not say which checks were silent, or why. A user cannot tell "nothing to check" from "could not read". Only the first run had the second case.

### Lessons for any target

- A disabled API makes checks silent. ForePass must report each check that produced no result, with the reason, in its report on coverage. It reads the enabled APIs and the resource listings to tell "nothing to check" from "could not read". Here 98 of 118 checks were silent in the first run and 92 in the second. Only 6 were silent because ForePass could not read.
- No single cloud tool covers serverless platforms well. ForePass adds its own read-only checks for Cloud Run and its equivalents: ingress, the runtime account, the accounts that services share, and access to secrets.
- Two applications in one project with one account share their secrets. ForePass reports the reach of each runtime account, by service.
- A benchmark's level does not fit every project. ForePass marks controls that do not apply, such as Access Approval without a support plan, rather than rating them High.
- A cloud CLI can offer to change the account. ForePass runs every cloud read without input, as an account that can change nothing.

## Summary of step 6

Every phase ran with the read-only profile. The live track sent 8,967 requests to three hosts in phase 4, and a few hundred to six hosts in the other phases. Each batch was logged with its time and the source address. The cloud track made read calls only, as an account that can change nothing.

The results about the sample went to the sample's team. The methods are the effects below.

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| L1 | The user confirms every live host and cloud account. ForePass proposes candidates from the target's files, read in context, from passive discovery, and from a listing of the cloud account's public services. The cloud listing runs before the live phases | Draft 4, sections "Solution overview" and "Rules for production safety" |
| L2 | Edge credentials are settings for specific hosts, named by kind and by environment variable. ForePass compares each protected path through the edge and at the origin | Draft 4, the live track |
| L3 | The report groups findings by cause, and labels who can fix each one: the user or the platform | Draft 4, section "Report outputs" |
| L4 | Checks know their context: certificate lifetime, TLDs on the HSTS preload list, the user's own domains, and controls that do not apply | Draft 4, section "Detection methods" |
| L5 | ForePass counts the requests of each tool itself, because some tools do not | Draft 4, section "Rules for production safety" |
| L6 | Nuclei runs a list that the read-only filter selects. The filter accepts payload lists that only fill paths. Panel templates run only when a fingerprint names the product | Draft 4, section "Tool candidates" |
| L7 | The API description drives the checks without a token. The target configuration can list routes that are public by design | Draft 4, the live track |
| L8 | The code track checks the order of middleware, and the live track confirms such findings with one request | Draft 4, the link stage |
| L9 | Cloud checks run without input, with a short-lived token only. The report lists silent checks with their reasons. ForePass adds its own checks for serverless ingress, runtime accounts, shared accounts, and access to secrets | Draft 4, the cloud track |
| L10 | The report states the share of known routes that the spider reached, with the routes from the map pre-pass | Draft 4, the live track |

## Questions for the acceptance of step 6

| # | Question | Proposed answer |
|---|---|---|
| Q5 | Do you accept effects L1 to L10? | Yes |
| Q6 | Will you turn on the Cloud Resource Manager API, so that a later run can read the IAM policy? | The user decides. Phase 6 can run again afterwards |
| Q7 | Do you accept step 6? | Yes |

## Answers on Draft 1, 10 December 2026

- Q5: the user asked where the effects are listed. They are in the section "Effects on ForePass" above. The user then accepted L1 to L10.
- Q6: yes. The user turned on the Cloud Resource Manager API. Phase 6 ran again with the same script, the same image, and the same account. The section "Second run, with the Cloud Resource Manager API on" records the result.
- Q7: yes. Step 6 was accepted.

## Follow-up: cloud tools beyond Prowler

The user asked on 10 December 2026 whether ForePass should extend Prowler, or use a better tool. The agent proposed Steampipe for ForePass's own cloud checks. The user approved a test, and asked for a look at ScoutSuite and at a read-only mode for Cloud Custodian.

### Why not extensions to Prowler

Prowler 5.53.0 loads custom checks from a folder with `--checks-folder`, for GCP too. A custom check must use one of Prowler's service clients, and Prowler has none for Cloud Run. A Cloud Run check would need a new client inside Prowler's internals, which change between releases. That conflicts with the rule that upgrades are deliberate.

### Steampipe

Steampipe is active. v2.6.0 came out on 8 December 2026, and the GCP plugin v1.15.0 on 2 December 2026. Turbot removed its container image on 13 March 2024, in commit `52af3a31`. Its FAQ says that Turbot does not publish or support a container definition. The last image on `ghcr.io` was built on 6 March 2024.

The test ran the release binary inside `python:3.13-slim`, which the user had approved in step 5. The user approved these four items:

| Item | Source | Check |
|---|---|---|
| Steampipe v2.6.0, `steampipe_linux_arm64.tar.gz` | GitHub release | SHA-256 `6b7fb08e43580c837d6201762a9379de00b9cd72567e0401cce1863149c16400` matched GitHub and the release's `checksums.txt`. No signature or attestation |
| Embedded PostgreSQL, `ghcr.io/turbot/steampipe/db:14.24.0` | Downloaded by Steampipe | Digest `sha256:2c6c69d1…`, pinned in the binary. It matched |
| FDW extension, `ghcr.io/turbot/steampipe/fdw:2.3.0` | Downloaded by Steampipe | Pinned by tag only. The installed digest `sha256:b864204b…` matched the digest the agent read before the run |
| GCP plugin, `ghcr.io/turbot/steampipe/plugins/turbot/gcp:1.15.0` | Downloaded by Steampipe | Pinned by tag only. The installed digest `sha256:00c51a83…` matched |

`06-experiments/phase6-steampipe.sh` repeats the test for any GCP project. The queries are in `06-experiments/steampipe/`. The container ran as `nobody`, with no capabilities, a read-only root, and Steampipe's whole install on tmpfs. It received only the one-hour token of the read-only account.

Four problems came up before the queries ran:

1. Steampipe needs the variable `USER`, because it is built without cgo.
2. The embedded PostgreSQL refuses root, and its `initdb` fails for a user ID with no entry in `/etc/passwd`. The image has `nobody`, so the container runs as 65534.
3. The connection must name the pinned plugin, `gcp@1.15.0`. With `gcp` alone, it looks for `gcp@latest` and stays incomplete.
4. The plugin asks every Cloud Run region, and fails with 403 on `me-central2`, which needs Google's approval. The script now takes a list of regions from the user. The error reached the report, which is the right behavior.

The run took about one minute. The four queries read the ingress of each service, the runtime account of each service, the accounts that services share, and each account's reach to secrets. Each result matched the agent's own reading of the project. The fourth query reads each account's reach to secrets, which no Prowler check covers. It took four short SQL files.

Two gaps remain:

- **Public access without IAM.** Cloud Run's setting `invokerIamDisabled: true` makes a service public with no IAM grant. Plugin v1.15.0 has no column for it, so a query of invoker grants can call such a service private. ForePass must read the setting from the Cloud Run API, or the plugin must add it.
- **Grants on one secret.** The plugin's secrets table has no IAM column. The query sees only grants on the whole project. For a target that grants access on each secret, Google's Policy Analyzer can fill the gap. It needs the Cloud Asset API.

### ScoutSuite

ScoutSuite is GPL-2.0 and not archived. Its last release, 5.14.0, came out on 10 May 2024, and its last commit is from the same week. It has 298 open issues. Its GCP rules cover BigQuery, Cloud SQL, Cloud Storage, DNS, Cloud Functions, Compute Engine, GKE, IAM, KMS, Memorystore, and logging. It has no Cloud Run and no Secret Manager. Prowler covers more and is maintained. ForePass does not use ScoutSuite.

### Cloud Custodian

Cloud Custodian is Apache-2.0 and active. 0.9.53.0 came out on 1 October 2026. Its GCP resources include Cloud Run services, jobs, and revisions, with an IAM filter for services, and secrets.

It has a dry run. `custodian run --dryrun` means "Don't execute actions but filter resources", in its own source. A policy without actions only lists resources. Custodian is still built to act. Its GCP actions include deleting a project and replacing a project's IAM policy. Its mode `gcp-audit` deploys a Cloud Function.

### Decisions on 10 December 2026

- Steampipe runs ForePass's own cloud checks.
- Cloud Custodian is an option. ForePass enforces the dry run itself.
- ForePass can ask users to create a read-only account, and offer guidance on how.

The agent proposes these rules for Custodian. ForePass always passes `--dryrun`. It refuses a policy that holds an action, or that names a mode other than pull. It runs Custodian only with a read-only account. Each rule alone would leave a gap, so ForePass applies all three.

### Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| L11 | ForePass's own cloud checks are Steampipe queries kept in the ForePass repository. ForePass builds its own Steampipe image from the release binary and a pinned base image. `upgrade.sh` records the binary's SHA-256 and the digests of the database, the FDW extension, and each plugin. The connection names the pinned plugin. The target configuration lists the regions to read | Draft 4, the cloud track and section "Tool candidates" |
| L12 | Where a plugin lacks a setting, ForePass reads it from the provider's API with the same read-only token. The first case is Cloud Run's `invokerIamDisabled` | Draft 4, the cloud track |
| L13 | Cloud Custodian is an option. ForePass passes `--dryrun`, refuses policies with actions or with a mode other than pull, and needs a read-only account | Draft 4, the cloud track |
| L14 | ForePass's documentation explains how to create a read-only account for each provider. For GCP: a service account with `roles/viewer` and `roles/iam.securityReviewer`, used by impersonation with a short token, no key file, and no access to secret values | Draft 4, section "Rules for production safety" |
| L15 | ScoutSuite is not used. Its GCP coverage is a subset of Prowler's, and its last release is from May 2024 | Draft 4, section "Tool candidates" |

### Question for the user

| # | Question | Proposed answer |
|---|---|---|
| Q8 | Do you accept effects L11 to L15? | Yes |

The user accepted L11 to L15 on 10 December 2026.
