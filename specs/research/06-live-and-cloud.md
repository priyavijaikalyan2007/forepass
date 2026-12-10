<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 55d03efd-f2e9-4df1-a051-8dda62f44f71
Created: 2026
-->

<!-- AGENT: Research step 6 output. It holds the approved plan, the results of all six phases, and the effects on ForePass. The owner accepted the step on 10 December 2026. Knobby is the sample target. The plan and its conclusions must hold for any target. -->

# ForePass research step 6: live and cloud tracks

- Status: Draft 1, with results of all six phases, accepted by the owner on 10 December 2026, with all questions answered
- Date: 9 December 2026
- Research step: 6 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, the brief's section "Rules for production safety", `specs/research/01-taxonomy.md` categories 13 to 15, and `specs/research/03-tool-survey.md`
- Next step: research step 7, `07-ai-exploration.md`. It starts after the owner accepts this document

## Purpose

Step 6 studies the live track and the cloud track. The live track sends requests to a deployed service from outside, as an attacker does. The cloud track reads cloud settings through the provider's interfaces.

Knobby's deployment is the sample, as Knobby's code was in steps 4 and 5. Nothing in the plan depends on Knobby. Each phase takes its inputs from the target configuration, and the section "Inputs for any target" lists them.

The step uses only the read-only profile. The decisions of 10 November 2026 renamed the brief's profile `safe` to `read-only`. Every rule of the brief's section "Rules for production safety" applies.

## Inputs for any target

ForePass never chooses a live host or a cloud account. The user lists them in the target configuration. ForePass can propose candidates from the target's own files, and the user confirms each one.

| Input | Where ForePass can find candidates | If the target has none |
|---|---|---|
| Hosts, and the environment of each | Host names in documentation, deploy scripts, infrastructure code, CORS lists, and redirect settings | The live track does not run |
| The API description | An OpenAPI or Swagger file in the repository, or a path such as `/openapi.json` on a host in scope | Phase 5 does not run, and the report states the gap |
| The cloud provider and account | Infrastructure code, deploy scripts, and CLI calls such as `gcloud` or `aws` | The cloud track does not run |
| The credential method | The user's choice, from the methods for that provider | The cloud track does not run |
| Request rates | ForePass defaults, which the user may lower | The defaults apply |

The proposal of candidates is static. It reads files and makes no request. Step 6 tests it on Knobby by comparing the candidates with the owner's answer to Q1.

The cloud track uses Prowler, which also covers AWS, Azure, and Kubernetes. Step 6 tests GCP only, because the sample runs on GCP. The report of step 6 states that limit.

## Scope that the owner must set for the sample

The agent read where each host name appears in Knobby's files. The context changes what each name is:

| Host | What Knobby's files say | Proposed |
|---|---|---|
| `knobby.io`, `www.knobby.io` | Marketing and publisher pages only, in `specs/infra/keycloak.prd.md` | In scope, production |
| `prod.knobby.io` | The production application, on Cloud Run. `smoke.sh` uses it | In scope, production |
| `dev.knobby.io` | The development application, also called staging. `smoke.sh` and `DOCUMENTATION.md` use it | In scope, development |
| `auth.knobby.io` | Keycloak, the identity provider, with the realm `knobby-prod` | In scope, production. The spider stays on public pages |
| `static.knobby.io` | The server for shared libraries and components. It appears in more than 6,000 lines | In scope, production |
| `docs.knobby.io` | Runbooks and MCP documentation, in plans and alert files | Only if it resolves |
| `api.knobby.io`, `app.knobby.io`, `apps.knobby.io`, `mcp.knobby.io` | Plans, requirements, and bug reports. `mcp.knobby.io` is "added when MCP work begins" | Only if it resolves |
| `test.knobby.io` | Not a host. It is a domain for test e-mail addresses that "is a non-existent domain reserved exclusively for testing" | Out of scope |
| `knobby-io-871965503155.asia-southeast1.run.app`, `knobby-io-5qvdsp73la-as.a.run.app` | The direct Cloud Run addresses, in `cloudrun-backup.yaml`. They bypass Cloudflare | In scope, production. Phase 2 and phase 3 only |

Two lessons apply to any target:

- A host name in a file is not always a host. `test.knobby.io` names an e-mail domain. ForePass must read the context of each name and mark its guess, and the user confirms.
- Names in plans may never have been deployed. Phase 1 resolves each candidate in DNS, and the user confirms only names that resolve.

Every host in scope gets the read-only profile in this step, including development hosts.

The cloud scope is one GCP project, `stellar-zoo-478023-v4`, from Knobby's script `monitor.sh`. The owner confirmed it on 10 December 2026.

## Plan

Each phase starts only after the previous one ends. The agent reports the results of phase 1 before phase 2 contacts any host.

| Phase | Tool | What it sends | Limit |
|---|---|---|---|
| 1. Discovery | subfinder, passive sources only | Queries to public sources such as certificate logs. No request reaches knobby.io | One run |
| 2. Transport | testssl.sh | TLS handshakes to port 443 of each host in scope | One host at a time |
| 3. Headers, cookies, and errors | ZAP baseline scan | `GET` requests from a spider, without a login. Passive rules only. Paths that look like logout or delete are excluded | 2 minutes of spidering for each host |
| 4. Exposure | Nuclei, with an approved list of templates | `GET` requests for exposed files, documentation pages, and administration panels | 2 requests each second, one at a time |
| 5. Operations without a token | A small script, which reads any OpenAPI 3 description | `GET` requests to each operation in the description, with no token | 1 request each second |
| 6. Cloud posture | Prowler, GCP provider | Read calls to the GCP interfaces | Prowler's defaults |

Phase 5 is the first column of the brief's authorization matrix. The columns with a low-privilege token and a token from another tenant need synthetic test tenants. They wait for the build phase.

Every request batch is logged with its time and the source address, as the brief requires. The source address on 9 December 2026 was `183.83.141.41`.

Each tool runs in a container as a user that is not root, with no added privileges and a read-only root file system. These containers need network access to reach the targets. That is the per-tool network setting that the owner decided on 9 December 2026.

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
- The Steampipe image was last built in March 2024. This is a correction to step 3, which selected Steampipe. Step 6 leaves it out, because Prowler covers categories 14 and 15.

## Credentials for the cloud track

The brief requires short-lived, read-only credentials and no stored key. On this machine there are two ways:

1. The owner signs in with `gcloud auth application-default login`. The agent mounts the credential file read-only into the Prowler container. The owner's account must have read roles only for the run, such as `roles/viewer` and `roles/iam.securityReviewer`.
2. The owner creates a service account with those two roles, and the agent impersonates it with a token that lasts one hour. No key file exists.

The second way matches the brief better. The first is quicker.

## What step 6 measures

These measures apply to any target. Knobby supplies the numbers.

- For each phase: the requests sent, the time taken, and the findings, sorted into true, false, and not yet known.
- For each tool: the settings it needed that a user must supply, and the settings ForePass can propose.
- The steps that needed a person's judgment. Each one is a point where a ForePass run must stop and ask, or must skip.
- Any sign that a phase affected the service, such as errors, rate limits, or slower responses.

## Questions for the owner

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Which hosts are in scope, and which of them are production? | The owner decides. Every host in scope gets the read-only profile |
| Q2 | Is `stellar-zoo-478023-v4` the cloud project, and which way of providing credentials do you choose? | Way 2, impersonation with a one-hour token |
| Q3 | Do you approve the five images and the Nuclei templates release? | Yes |
| Q4 | Do the columns of the authorization matrix that need tokens wait for the build phase? | Yes |

## Owner answers on 10 December 2026

The owner approved the plan and asked that it hold for any target. The section "Inputs for any target" answers that.

- Q1: the owner asked for an explanation. The agent rewrote the scope table above from the context of each name. The owner then set the scope:
  - `auth.knobby.io`, the Keycloak identity provider. Production.
  - `prod.knobby.io`, the application. Production.
  - `static.knobby.io`, static assets on Cloudflare Workers and the Cloudflare CDN, with no custom edge code. Production.
  - The two Cloud Run addresses, which serve `auth.knobby.io` and `prod.knobby.io`. Production.
  - `www.knobby.io` and `dev.knobby.io` do not exist yet. Testing is local only, so `test.knobby.io` never exists. The other names from plans are out of scope.

The proposal from Knobby's files found all three hosts and both Cloud Run addresses. It also proposed eight names that do not exist or are out of scope. The owner did not name the apex `knobby.io`, so it stays out of scope. Phase 1 reports whether it resolves.
- Q2: yes. The project is `stellar-zoo-478023-v4`, and the credential is a one-hour token for a service account with read roles.
- Q3: yes. The five images and Nuclei templates v10.5.3 are approved.
- Q4: yes. The columns of the authorization matrix that need tokens wait for the build phase.

## Results of phase 1, discovery

The phase ran on 10 December 2026 from 09:09:03 to 09:10:06 UTC. `06-experiments/phase1-discovery.sh` repeats it for any domain. subfinder ran as user 65534 with a read-only root file system. Its requests went to public sources and public DNS resolvers. No request reached a host of `knobby.io`.

| Name | Sources | Resolves | In the owner's scope |
|---|---|---|---|
| `prod.knobby.io` | 4 certificate and DNS sources | Yes, to Cloudflare | Yes |
| `auth.knobby.io` | 4 | Yes, to Cloudflare | Yes |
| `static.knobby.io` | 3 | Yes, to Cloudflare | Yes |
| `www.knobby.io` | 4 | Yes, to Cloudflare | No. The owner says it does not exist yet |
| `blog.knobby.io` | 4 | Yes, to Cloudflare | No. No file in Knobby names it |
| `demo.knobby.io` | 4 | Yes, to Cloudflare | No. No file in Knobby names it |

The apex `knobby.io` also resolves to Cloudflare. A random name under `knobby.io` does not resolve, so the zone has no wildcard record. `www`, `blog`, and `demo` have their own DNS records, and certificates name them.

Two results apply to any target:

- Passive discovery found two names that neither the target's files nor the owner named. A name that resolves but that the owner does not know is a finding of category 13 in its own right. ForePass reports it and does not test it until the user adds it to the scope.
- The DNS records point to the CDN, so the CDN hides the origin. The Cloud Run addresses reach the origin directly. Phases 2 and 3 test both paths, because a CDN can add or remove headers.

### The owner's answer, and a check of `www` and `demo`

The owner added `blog.knobby.io` to the scope on 10 December 2026. It is a static site on the Cloudflare CDN. The owner did not know that `demo.knobby.io` had a record, and expected no content at `www.knobby.io`. The owner asked the agent to check both.

The agent sent three `GET` requests, one second apart, at 09:26 UTC from `183.83.141.41`:

| Request | Answer | Meaning |
|---|---|---|
| `https://www.knobby.io/cdn-cgi/trace` | 200, from the Cloudflare edge | Shows the source address. No third party is needed |
| `https://www.knobby.io/` | 200, the 19-byte body "Under Construction.", served by Cloudflare | `www` serves a placeholder page |
| `https://demo.knobby.io/` | 525 from Cloudflare | Cloudflare cannot complete a TLS handshake with the origin of `demo` |

The 525 means that the `demo` record points to an origin that no longer serves TLS correctly. If that origin is an address that the owner no longer holds, someone else could take it. With Cloudflare's "Full" mode, which does not check the origin certificate, that person could serve content as `demo.knobby.io`. The agent cannot see the origin through the CDN. The owner can check the record in Cloudflare and delete it if it is unused.

For any target, a proxied name that answers 525, 521, or 522 is a finding of category 13: a record that points to an origin that is gone or broken.

The final scope of the live track is `auth`, `prod`, `static`, and `blog` under `knobby.io`, and the two Cloud Run addresses. All of them are production.

## Results of phase 2, transport

The phase ran on 10 December 2026 from 10:25:01 to 10:34:38 UTC, from `183.83.141.41`. `06-experiments/phase2-transport.sh` repeats it for any list of hosts. testssl.sh 3.2 ran as the image's own user, 1000, because the script lives in that user's home folder. It checked protocols, cipher groups, forward secrecy, server preferences, and the certificate, with one address for each host. It took about 95 seconds for each host under amd64 emulation. The vulnerability probes were left out.

| Host | Served by | TLS 1.0 and 1.1 | 3DES | Certificate |
|---|---|---|---|---|
| `prod`, `auth`, `static` | Cloudflare | Offered | Offered | `knobby.io` and `*.knobby.io`, valid to 28 February 2027 |
| `blog` | Cloudflare | Offered | Offered | `blog.knobby.io` and `*.blog.knobby.io`, valid to 6 February 2027 |
| Both Cloud Run addresses | Google | Not offered | Not offered | Google's shared certificate for `*.a.run.app` and the regional names |

testssl.sh reported 144 items at the levels LOW and MEDIUM. They sort into these groups:

| Group | Items | Kind | Who can fix it |
|---|---|---|---|
| TLS 1.0, TLS 1.1, and 3DES at the Cloudflare edge | 48 | True | The owner, with one zone setting: the minimum TLS version 1.2 |
| CBC ciphers in TLS 1.2 at the Cloudflare edge | 52 | True, low | The owner, with Cloudflare's setting for cipher suites |
| No CAA record for `knobby.io` | 8 | True, low | The owner, with one DNS record |
| CBC ciphers and session tickets at Google's front end | 16 | True, but not the owner's to change | Google. Only a load balancer with its own TLS policy changes it |
| Trust through a wildcard certificate, and SHA-1 among the signature algorithms | 16 | Information | No one needs to act |
| The `blog` certificate expires in 57 days, under testssl.sh's limit of 60 | 4 | False | Cloudflare renews its 90-day certificates by itself |

Every host also had one WARN about the tool's own OpenSSL build. It is not a finding.

Three results apply to any target:

- Group findings by root cause. 108 of the 144 items come from three settings that the owner controls.
- Label who can act. A finding that only the platform can fix belongs in a separate list.
- A fixed limit for certificate expiry is wrong for short-lived certificates. The limit must scale with the certificate's lifetime, such as one third of it.

## Results of phase 3, headers, cookies, and errors

The phase ran on 10 December 2026 from 10:38:18 to 10:39:58 UTC, from `183.83.141.41`. `06-experiments/phase3-headers.sh` repeats it for any list of hosts. ZAP 2.17.1 ran its spider and its passive rules through an automation plan, as the image's own user, 1000. The spider submitted no form and skipped paths that look like logout or delete. No active rule ran. One more `GET` at 10:40 UTC checked one result by hand.

Each host took under 20 seconds. The spider found 4 to 88 URLs on each host and stopped before the limit of 2 minutes. The application builds most pages with script, so a spider that follows links sees only part of it. ZAP's report does not count the requests it sent. ForePass must count them itself, for the request log.

ZAP reported 58 alert types over the six hosts, with 313 instances. 43 types are at the levels Medium and Low. They sort into these groups:

| Group | Alert types | Kind | Who can fix it |
|---|---|---|---|
| No `Strict-Transport-Security` header on any host | 6 | True for the four names under `knobby.io`. False for the two Cloud Run addresses, because the whole `.app` domain is on the browsers' HSTS preload list | The owner, with Cloudflare's HSTS setting |
| The application's CSP holds only `frame-ancestors 'self'`, on `prod` and both Cloud Run addresses | 12 | True | The owner, in `api/Middleware/FramingRefusal.cs:35` |
| No `X-Content-Type-Options` on the application, and on Keycloak's `robots.txt` | 4 | True | The owner, in the application and in Keycloak |
| Keycloak's default CSP, and the CSP of `blog` | 8 | True, low | The owner |
| Scripts and styles from `static.knobby.io` without `integrity` attributes | 8 | True, low | The owner. The source is the owner's own CDN, so the risk is a change on that CDN |
| `Access-Control-Allow-Origin: *` on `static` | 1 | Information. A public asset CDN needs it | No one needs to act |
| Cookies of Cloudflare Access, and a page of Cloudflare's e-mail protection without a CSP | 3 | True, but not the owner's to change | Cloudflare |
| No anti-CSRF token on Keycloak's start page | 1 | Probably false. The page changes no state | No one needs to act |

The second and third groups break the target's own rule. Knobby's `SECURITY_GUIDELINES.md:20` asks for `X-Content-Type-Options: nosniff` and a strict CSP.

`https://auth.knobby.io/admin/` answers 302 to a Cloudflare Access login. The Keycloak console is protected at the edge.

Both Cloud Run addresses serve the application, with the same pages as `prod.knobby.io`. They are the two address forms of one Cloud Run service. Keycloak runs as a different service, whose address step 6 has not seen. A Cloud Run address reaches the service without Cloudflare. If Keycloak's service accepts traffic from the internet, its console may be reachable there without Cloudflare Access. Phase 6 reads the ingress setting of each service. No request will look for that address.

Five results apply to any target:

- Group by server and by setting. 43 alert types come from about eight causes.
- Check the HSTS preload list before a missing HSTS header is reported. Some top-level domains, such as `.app` and `.dev`, are preloaded as a whole.
- Know the owner's domains. ZAP calls `static.knobby.io` a cross-domain source, but the owner runs it. The scope lists the owner's domains, and the report lowers the level of such alerts.
- Compare the edge with the origin. A control at the CDN, such as Cloudflare Access or HSTS, does not protect a direct address of the origin.
- Link the live track to the code track. A header name in a live finding leads to the code that sets it and to the target's own rule. Here the link is `FramingRefusal.cs:35` and `SECURITY_GUIDELINES.md:20`.
- A spider that follows links does not cover a script-driven application. The report states the share of known routes that the spider reached. The routes come from the map pre-pass.

## Discovery in the cloud account

The owner said on 10 December 2026 that the Keycloak service runs in the same project, and asked the agent to look again. The owner also pointed to `smoke.sh` in Knobby's second repository, `knobby/idp`, which reaches past Cloudflare Access with a service token.

The agent listed the project's Cloud Run services as the service account `forepass-reader`, through impersonation. This was one read call to the GCP interfaces.

| Service | Ingress | Addresses | Known before |
|---|---|---|---|
| `knobby-io` | All | `knobby-io-871965503155.asia-southeast1.run.app`, `knobby-io-5qvdsp73la-as.a.run.app` | Yes, from the files of `knobby/apps` |
| `knobbyauth` | All | `knobbyauth-871965503155.asia-southeast1.run.app`, `knobbyauth-5qvdsp73la-as.a.run.app` | Only in `knobby/idp/cloudrun.yaml` |
| `modfin` | All | `modfin-871965503155.asia-southeast1.run.app`, `modfin-5qvdsp73la-as.a.run.app` | No. The owner has not named it |

Passive discovery cannot see these addresses, because they live under Google's domain. Only the cloud account lists them.

### Keycloak's admin interface answers without Cloudflare Access

The agent sent three `GET` requests without a token between 11:14:57 and 11:15:08 UTC, from `183.83.141.41`:

| Request | Answer |
|---|---|
| `https://knobbyauth-871965503155.asia-southeast1.run.app/admin/` | 302 to `https://auth.knobby.io/admin/master/console/`, from Keycloak. `KC_HOSTNAME` sends the console back through Cloudflare |
| `https://knobbyauth-871965503155.asia-southeast1.run.app/admin/realms/master` | 401 from Keycloak itself, through Google's front end |
| `https://auth.knobby.io/admin/realms/master` | 302 to the Cloudflare Access login |

Cloudflare Access guards the admin REST interface only on `auth.knobby.io`. On the Cloud Run address, the same interface answers directly. Keycloak still requires a token, so the interface is not open. But the edge gate is a layer of defense that an attacker can step around. The cause is the ingress setting "all" on `knobbyauth`, with no check at the origin that a request came through Cloudflare.

The same holds for `knobby-io`. Its Cloud Run addresses serve the application without Cloudflare's protections.

### Credentials for an edge gate

`knobby/idp/smoke.sh` reads a Cloudflare Access service token from two environment variables, `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`. It sends the headers `CF-Access-Client-Id` and `CF-Access-Client-Secret`. It passes them to curl through a configuration file in a process substitution, so the secret never appears in the process list. The owner keeps the token in Secret Manager.

The owner asked for the same setting in ForePass. The agent proposes these rules, for any target and any edge gate:

- The target configuration names an edge credential for each host that needs one. It names the kind, such as a Cloudflare Access service token, and the environment variables that hold its parts. It never holds a value.
- ForePass reads the values at run time and gives them only to the containers of tools that contact that host. It writes them to a file on the container's tmpfs, not to its environment or its command line.
- No log, report, or request record holds a value. Request records note that an edge credential was used.
- An edge credential only passes the edge gate. It is not a login to the application, and it does not change the profile. The read-only profile still sends only `GET` requests.
- With an edge credential, ForePass tests the same paths through the edge and at the origin, so it can show where the gate applies.

### The owner's answer on HSTS

The owner has not turned on HSTS for `knobby.io` yet, because the apex and `www` are not set up. That condition applies to HSTS preload, which needs `includeSubDomains` and the apex. A plain HSTS header on `prod`, `auth`, `static`, and `blog`, without `includeSubDomains`, does not need the apex. The report should say which of the two a fix needs.

### Lessons for any target

- Run the cloud listing of public services before the live phases. The cloud track adds addresses that passive discovery cannot see, and the owner confirms each one.
- A system can span several repositories. The scope can name more than one, and the map pre-pass reads each.
- For each service behind a CDN or an access gate, compare a protected path through the edge with the same path at the origin. A difference is a finding of category 13.

### Owner answers on the edge gate and the scope

The owner answered on 10 December 2026:

- The bypass of the edge gate is a check that ForePass runs on every cloud service behind a CDN or an access gate.
- The owner agreed with the points on HSTS.
- `modfin` is a separate application. It stays out of scope, because a later step uses it to validate ForePass.
- The owner will set up a Cloudflare Access service token when the tool is ready. Phase 4 runs without one. An edge credential is a setting that the user gives for specific hosts or domains, when they need it.
- The addresses of `knobbyauth` are in scope, because the owner's answer to Q1 included the Cloud Run addresses that serve `auth.knobby.io`.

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
| Another protocol | 3 |
| Request to another host | 1 |
| Method other than `GET` | 1 |

The list has the SHA-256 `1fea9fdf0e9d1b9cd50860a091967eab89b1f910af8042d3b51439984c3d647d`. Nuclei v3.11.1 validated every template offline, with no network.

The kept templates name about 2,600 distinct paths. At 2 requests each second, one at a time, each host takes about 22 minutes, and six hosts take about 2 hours and 15 minutes.

## Results of phase 4, exposure

The owner limited phase 4 to `prod.knobby.io`, `auth.knobby.io`, and the Cloud Run address `knobbyauth-871965503155.asia-southeast1.run.app`. The phase ran on 10 December 2026 from 11:27:27 to 12:44:41 UTC, from `183.83.141.41`. `06-experiments/phase4-exposure.sh` repeats it for any list of hosts. Nuclei v3.11.1 ran as user 65534 with one connection, at most 2 requests each second, no retries, and no out-of-band callbacks.

| Host | Requests | Errors | Time | Results |
|---|---|---|---|---|
| `prod.knobby.io` | 2,989 | 14 | 25 minutes 44 seconds | 11 |
| `auth.knobby.io` | 2,989 | 14 | 25 minutes 39 seconds | 1 |
| `knobbyauth` Cloud Run address | 2,989 | 14 | 25 minutes 49 seconds | 0 |

Nuclei merged the 3,095 templates into 2,979 requests for each host. Each run took about 26 minutes, a little longer than the estimate of 22.

All 12 results have the level "info":

| Result | Host | Count | Kind |
|---|---|---|---|
| Missing headers: `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`, the three `Cross-Origin-*` policies, and `X-Permitted-Cross-Domain-Policies` | `prod` | 8 | True. Phase 3 found the first two. The others are hardening without a known attack |
| A CSP that holds only `frame-ancestors 'self'` | `prod` | 2 | True. The same as phase 3 |
| Scripts from `static.knobby.io` without `integrity` | `prod` | 1 | True, low. The same as phase 3 |
| The cookie of Cloudflare Access without `SameSite=Strict` | `auth` | 1 | True, but Cloudflare's to change |

No template found an exposed file, a configuration file, or an administration panel. The selected list holds Keycloak templates, such as `keycloak-admin-panel` and `keycloak-openid-config`. They did not match, because the console redirects to Cloudflare Access or to `auth.knobby.io`, and Nuclei does not follow redirects by default.

Three results apply to any target:

- The list from the read-only filter was precise. It reported nothing false in about 9,000 requests. On this target it added little to phase 3, because the target exposes no common product.
- Nuclei did not find the bypass of the edge gate. The admin interface answers 401 at the origin, and no template treats that as a finding. The comparison of a protected path through the edge and at the origin must be ForePass's own check.
- The cost is about 3,000 requests and 26 minutes for each host at 2 requests each second. ForePass should run the panel templates only when the map pre-pass or a fingerprint names a product, and run the exposure and misconfiguration templates on every host.

### A gap in the template filter

The filter left out `http/exposures/apis/swagger-api.yaml`, because it has a payload list. That list holds only paths, such as `/swagger/v1/swagger.json`, for `GET` requests. 59 templates were left out for a payload list, and some of them may be as harmless. The filter must accept a payload list when every request is a `GET` and the payloads fill only the path.

## Finding K4: the OpenAPI document is public

Phase 5 reads the target's API description. Knobby's `api/Program.cs` builds it with NSwag and serves it at `/swagger/v1/swagger.json`. Lines 384 to 417 call `app.UseOpenApi()` and `app.UseSwaggerUi()`, and then add a middleware with the comment "Protect Swagger endpoints with authentication". That middleware checks the session cookie for every path under `/swagger`.

ASP.NET runs middleware in the order of registration. The NSwag middleware answers a request for the document and ends the pipeline, so the guard never runs for it. The live repository has the same order at commit `c2c4c7c4`.

One `GET` without a cookie, on 10 December 2026 at 12:45:54 UTC, confirmed it. `https://prod.knobby.io/swagger/v1/swagger.json` answered 200 with the whole document: OpenAPI 3.0.0, 640,621 bytes, 330 paths, and 428 operations. The operations are 165 `GET`, 130 `POST`, 71 `PUT`, 56 `DELETE`, and 6 `PATCH`.

The document does not let anyone in. But it lists every route, including internal and administrative ones, and the code's own comment says that it must not be public. The fix is to register the guard before `UseOpenApi()` and `UseSwaggerUi()`.

K4 shows the link stage across tracks. The code track can find the order of middleware statically, and the live track confirms it with one request. Nuclei's template for this path was in the gap of the filter above.

Two results apply to any target:

- A check of middleware order applies to every framework with a pipeline, such as ASP.NET, Express, and Spring. A guard that a handler before it can bypass is a finding of the code track.
- An API description is the input of phase 5. When the target serves it, ForePass records whether it needs a login, and compares that with the target's intent.

## Results of phase 5, operations without a token

The phase ran on 10 December 2026 from 12:46:51 to 12:50:02 UTC, from `183.83.141.41`, on `prod.knobby.io`. `06-experiments/phase5-operations.py` repeats it for any OpenAPI 3 description and any host. It ran in the approved `python:3.13-slim` image as user 65534, at 1 request each second. It sent the 165 `GET` operations of the public document from K4, with no token and no cookie, and followed no redirect. It filled path and required query parameters with fixed values by type.

| Answer | Operations |
|---|---|
| 401 | 154 |
| 200 | 7 |
| 400 | 2 |
| 404 | 1 |
| 405 | 1 |

The 7 answers with status 200 are public by design. Each pair of routes has a versioned and an older form:

| Route | Answer |
|---|---|
| `/api/v1/Auth/me`, `/api/Auth/me` | `{"authenticated":false}` |
| `/api/v1/Auth/config`, `/api/Auth/config` | The issuer, client identifier, and URLs of the sign-in flow. No secret |
| `/api/v1/health/version` | The version, the Git commit `c2c4c7c4`, and the build time |
| `/api/v1/mcp/consent/bundles` | The list of permission bundles for MCP clients |
| `/.well-known/oauth-protected-resource` | The resource metadata that RFC 9728 defines as public |

The others:

- `/api/v1/Auth/validate-invitation` answered 400 to the fixed value, as expected.
- `/mcp` answered 405, because MCP uses `POST`.
- `/api/v1/test-auth/status` answered 404. Knobby turns off its test sign-in outside the test environment, but the public document still lists the route.

No operation answered with a server error or with data that needs a login.

The version route tells anyone the exact commit in production. That is low risk while the repository is private.

Three results apply to any target:

- The document declared no security on any operation. ForePass cannot learn from it which operations are meant to be public. The link stage must read the framework's own markers, such as `[AllowAnonymous]` or a list of public paths, and Knobby uses neither. Its controllers check the session themselves. A target configuration can list the routes that are public by design.
- An API description is the cheapest map of a live service. 165 requests in about three minutes covered every read operation, where a spider reached a few dozen pages.
- `POST`, `PUT`, `PATCH`, and `DELETE` operations wait for the read-write profile, and the columns of the matrix that need tokens wait for the build phase.

## Results of phase 6, cloud posture

The phase ran on 10 December 2026 from 12:52:48 to 12:53:48 UTC. `06-experiments/phase6-cloud.sh` repeats it for any GCP project and any read-only service account. The host minted a one-hour access token for `forepass-reader` by impersonation. The container received only that token, through `CLOUDSDK_AUTH_ACCESS_TOKEN` in an environment file that only the user can read. It never saw the owner's own credentials or a key file. Prowler 5.53.0 ran as user 1000.

Prowler ran 118 checks in 55 seconds and reported 62 results: 30 passed and 32 failed. Those 62 results came from 20 checks. The other 98 checks reported nothing. Draft 1 first said that 56 checks were silent. That number subtracted results from checks, and was wrong.

### What Prowler could not see

- The Cloud Resource Manager API is off in the project. Without it, no one can read the project's IAM policy through the API. Prowler gave no warning, and its 6 checks of project bindings and audit settings reported nothing. A later `gcloud` call by the agent failed with `SERVICE_DISABLED` for the same reason.
- Prowler 5.53.0 has no checks for Cloud Run. Its GCP services are Compute Engine, Cloud SQL, Cloud Storage, IAM, logging, and 17 others. The ingress setting behind the bypass of the edge gate came from the agent's own `gcloud run services list`.

`gcloud` offered to turn on the API and retry. The command ran without input, so the answer was no. `forepass-reader` has no permission to turn on an API.

### Failed checks

| Group | Results | Kind |
|---|---|---|
| Secrets without automatic rotation | 16 | True, low. Most are client secrets and passwords from other systems, which Secret Manager cannot rotate by itself |
| No log-based metric and alert for 9 kinds of configuration change, and no log sink | 10 | True. These are CIS benchmark controls. Their value for one small project is the owner's decision |
| Access Approval is off | 1 | Not applicable. Access Approval needs a support plan or Assured Workloads. Prowler rates it High |
| Cloud Asset Inventory is off | 1 | True, hardening. Prowler rates it High |
| Service accounts unused for 180 days | 4 | Mixed. See below |

The four results on unused service accounts disagree with what runs:

| Account | Prowler says | What runs |
|---|---|---|
| `871965503155-compute@developer` | Unused | `knobby-io` and `modfin` run as it. False |
| `keycloak-runner` | Unused | `knobbyauth` runs as it. False |
| `knobby-keycloak-service` | Unused | No service runs as it. Probably true |
| `modfin-runtime` | Unused | No service runs as it. Probably true |

A fifth result fails `forepass-reader` with the detail "was used over the last 180 days". The status and the detail contradict each other.

### Finding K5: one service account can read every secret

The project's IAM policy, which the owner pasted on 10 December 2026, grants `roles/secretmanager.secretAccessor` on the whole project to two accounts: the default compute account and `knobby-keycloak-service`. The agent's listing shows which account each service runs as:

| Service | Runs as |
|---|---|
| `knobby-io` | The default compute account |
| `modfin` | The default compute account |
| `knobbyauth` | `keycloak-runner` |

So `modfin`, a separate application, can read all 16 secrets of Knobby, such as the database connection string, the Keycloak admin client secret, the OAuth client secrets, and the MCP handoff key. `knobby-io` can read Keycloak's own secrets, such as its database password and its bootstrap password, which it does not need. `knobby-keycloak-service` has the same reach, and nothing seems to use it.

The fix is a dedicated account for each service, with access to its own secrets only, granted on each secret and not on the project. Prowler did not report this in either run. The section below shows why.

### Second run, with the Cloud Resource Manager API on

The owner turned on the API on 10 December 2026, at the agent's request. The phase ran again from 15:58:50 to 16:00:03 UTC, with the same script, image, and account.

Prowler reported 68 results from 26 checks: 33 passed and 35 failed. Every result of the first run came back the same. The API added 6 checks:

| Check | Result |
|---|---|
| Audit logs for data access are on | Fail. True. The project logs no reads of data |
| Audit logs for Cloud Storage are on | Fail. True, but the project has no bucket |
| VPC Service Controls cover Cloud Storage | Fail. Not applicable. It needs an organization, and the project has none |
| No user holds a service role at project level | Pass |
| Separation of duties for KMS roles | Pass |
| Separation of duties for service account roles | Pass |

Prowler still missed K5. Its check `iam_sa_no_administrative_privileges` passed all five accounts, because it looks only for owner, editor, and admin roles. Read access to every secret is not an admin role, so no Prowler check covers it. ForePass needs its own check of each runtime account's reach.

The 92 checks that stay silent have nothing to check. A listing of the enabled APIs and one bucket listing, both as `forepass-reader`, show why:

| Service | Silent checks | Reason |
|---|---|---|
| Compute Engine | 32 | The API is off. The project uses Cloud Run only |
| Cloud SQL | 25 | The Cloud SQL Admin API is off |
| Cloud Storage buckets | 8 | The project has no bucket |
| Vertex AI, API keys, DNS, KMS, Cloud Functions, App Engine, Dataproc, GKE | 20 | The API is off, or the service has no resource |
| BigQuery | 3 | The API is on, but the project has no dataset |
| IAM | 4 | No user-managed keys, no organization, and no workload identity pool |

Prowler does not say which checks were silent, or why. A user cannot tell "nothing to check" from "could not read". Only the first run had the second case.

### Lessons for any target

- A disabled API makes checks silent. ForePass must report each check that produced no result, with the reason, in its report on coverage. It reads the enabled APIs and the resource listings to tell "nothing to check" from "could not read". Here 98 of 118 checks were silent in the first run and 92 in the second. Only 6 were silent because ForePass could not read.
- No single cloud tool covers serverless platforms well. ForePass adds its own read-only checks for Cloud Run and its equivalents: ingress, the runtime account, the accounts that services share, and access to secrets.
- Two applications in one project with one account share their secrets. ForePass reports the reach of each runtime account, by service.
- A benchmark's level does not fit every project. ForePass marks controls that do not apply, such as Access Approval without a support plan, rather than rating them High.
- A cloud CLI can offer to change the account. ForePass runs every cloud read without input, as an account that can change nothing.

## Summary of step 6

Every phase ran with the read-only profile. The live track sent 8,967 requests to three hosts in phase 4, and a few hundred to six hosts in the other phases. Each batch is logged with its time and the source address. The cloud track made read calls only, as an account that can change nothing.

| Finding | Track | What it is | Who fixes it |
|---|---|---|---|
| Keycloak's admin interface answers at its Cloud Run address without Cloudflare Access | Live and cloud | The edge gate can be bypassed. Keycloak still requires a token | The owner: ingress, or a check at the origin |
| K4: the OpenAPI document is public | Code and live | The guard runs after NSwag's middleware | The owner, in `api/Program.cs` |
| K5: one service account can read every secret | Cloud | `modfin` and `knobby-io` share the default compute account, which has project-wide access to secrets | The owner: one account for each service |
| TLS 1.0, TLS 1.1, and 3DES at the edge, and no CAA record | Live | Cloudflare defaults | The owner, in Cloudflare |
| No HSTS on the names under `knobby.io` | Live | Waits for the apex and `www` only for preload | The owner, in Cloudflare |
| The application's CSP holds only `frame-ancestors`, and no `X-Content-Type-Options` | Code and live | Breaks Knobby's `SECURITY_GUIDELINES.md:20` | The owner, in `FramingRefusal.cs` |
| `demo.knobby.io` answers 525 | Live | A record whose origin is gone or broken | The owner, in Cloudflare DNS |

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| L1 | The user confirms every live host and cloud account. ForePass proposes candidates from the target's files, read in context, from passive discovery, and from a listing of the cloud account's public services. The cloud listing runs before the live phases | Draft 4, sections "Solution overview" and "Rules for production safety" |
| L2 | Edge credentials are settings for specific hosts, named by kind and by environment variable. ForePass compares each protected path through the edge and at the origin | Draft 4, the live track |
| L3 | The report groups findings by cause, and labels who can fix each one: the owner or the platform | Draft 4, section "Report outputs" |
| L4 | Checks know their context: certificate lifetime, TLDs on the HSTS preload list, the owner's own domains, and controls that do not apply | Draft 4, section "Detection methods" |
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
| Q6 | Will you turn on the Cloud Resource Manager API, so that a later run can read the IAM policy? | The owner decides. Phase 6 can run again afterwards |
| Q7 | Do you accept step 6? | Yes |

## Owner answers on Draft 1, 10 December 2026

- Q5: the owner asked where the effects are listed. They are in the section "Effects on ForePass" above. The owner then accepted L1 to L10.
- Q6: yes. The owner turned on the Cloud Resource Manager API. Phase 6 ran again with the same script, the same image, and the same account. The section "Second run, with the Cloud Resource Manager API on" records the result.
- Q7: yes. The owner accepted step 6.

## Follow-up: cloud tools beyond Prowler

The owner asked on 10 December 2026 whether ForePass should extend Prowler, or use a better tool. The agent proposed Steampipe for ForePass's own cloud checks. The owner approved a test, and asked for a look at ScoutSuite and at a read-only mode for Cloud Custodian.

### Why not extensions to Prowler

Prowler 5.53.0 loads custom checks from a folder with `--checks-folder`, for GCP too. A custom check must use one of Prowler's service clients, and Prowler has none for Cloud Run. A Cloud Run check would need a new client inside Prowler's internals, which change between releases. That conflicts with the rule that upgrades are deliberate.

### Steampipe

Steampipe is active. v2.6.0 came out on 8 December 2026, and the GCP plugin v1.15.0 on 2 December 2026. Turbot removed its container image on 13 March 2024, in commit `52af3a31`. Its FAQ says that Turbot does not publish or support a container definition. The last image on `ghcr.io` was built on 6 March 2024.

The test ran the release binary inside `python:3.13-slim`, which the owner had approved in step 5. The owner approved these four items:

| Item | Source | Check |
|---|---|---|
| Steampipe v2.6.0, `steampipe_linux_arm64.tar.gz` | GitHub release | SHA-256 `6b7fb08e43580c837d6201762a9379de00b9cd72567e0401cce1863149c16400` matched GitHub and the release's `checksums.txt`. No signature or attestation |
| Embedded PostgreSQL, `ghcr.io/turbot/steampipe/db:14.24.0` | Downloaded by Steampipe | Digest `sha256:2c6c69d1…`, pinned in the binary. It matched |
| FDW extension, `ghcr.io/turbot/steampipe/fdw:2.3.0` | Downloaded by Steampipe | Pinned by tag only. The installed digest `sha256:b864204b…` matched the digest the agent read before the run |
| GCP plugin, `ghcr.io/turbot/steampipe/plugins/turbot/gcp:1.15.0` | Downloaded by Steampipe | Pinned by tag only. The installed digest `sha256:00c51a83…` matched |

`06-experiments/phase6-steampipe.sh` repeats the test for any GCP project. The queries are in `06-experiments/steampipe/`. The container ran as `nobody`, with no capabilities, a read-only root, and Steampipe's whole install on tmpfs. It received only the one-hour token of `forepass-reader`.

Four problems came up before the queries ran:

1. Steampipe needs the variable `USER`, because it is built without cgo.
2. The embedded PostgreSQL refuses root, and its `initdb` fails for a user ID with no entry in `/etc/passwd`. The image has `nobody`, so the container runs as 65534.
3. The connection must name the pinned plugin, `gcp@1.15.0`. With `gcp` alone, it looks for `gcp@latest` and stays incomplete.
4. The plugin asks every Cloud Run region, and fails with 403 on `me-central2`, which needs Google's approval. The script now takes a list of regions from the user. The error reached the report, which is the right behaviour.

The run on 10 December 2026, from 16:26:10 to 16:27:05 UTC, gave these results:

| Query | Result | Matches step 6 |
|---|---|---|
| `01-serverless-ingress` | All three services have ingress `INGRESS_TRAFFIC_ALL` | Yes |
| `02-runtime-accounts` | `knobby-io` and `modfin` run as the default compute account. `knobbyauth` runs as `keycloak-runner` | Yes |
| `03-shared-accounts` | The default compute account serves two services | Yes, K5 |
| `04-secret-reach` | The default compute account and `knobby-keycloak-service` can read all 16 secrets. No service runs as `knobby-keycloak-service`. The owner's own account holds `roles/owner` | Yes, K5, with no help from the agent |

Steampipe found K5, which Prowler missed in both runs. It took four short SQL files.

Two gaps remain:

- **Public access without IAM.** The first query reported that no service has a public invoker. That was false. A direct read of the Cloud Run API shows `invokerIamDisabled: true` on `knobbyauth`. That setting makes a service public with no IAM grant. Plugin v1.15.0 has no column for it. ForePass must read the setting from the Cloud Run API, or the plugin must add it.
- **Grants on one secret.** The plugin's secrets table has no IAM column. The query sees only grants on the whole project. Knobby's grants are all project-wide, so the result is complete here. For other targets, Google's Policy Analyzer can fill the gap. It needs the Cloud Asset API.

### ScoutSuite

ScoutSuite is GPL-2.0 and not archived. Its last release, 5.14.0, came out on 10 May 2024, and its last commit is from the same week. It has 298 open issues. Its GCP rules cover BigQuery, Cloud SQL, Cloud Storage, DNS, Cloud Functions, Compute Engine, GKE, IAM, KMS, Memorystore, and logging. It has no Cloud Run and no Secret Manager. Prowler covers more and is maintained. ForePass does not use ScoutSuite.

### Cloud Custodian

Cloud Custodian is Apache-2.0 and active. 0.9.53.0 came out on 1 October 2026. Its GCP resources include Cloud Run services, jobs, and revisions, with an IAM filter for services, and secrets.

It has a dry run. `custodian run --dryrun` means "Don't execute actions but filter resources", in its own source. A policy without actions only lists resources. Custodian is still built to act. Its GCP actions include deleting a project and replacing a project's IAM policy. Its mode `gcp-audit` deploys a Cloud Function.

### Owner decisions on 10 December 2026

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

### Question for the owner

| # | Question | Proposed answer |
|---|---|---|
| Q8 | Do you accept effects L11 to L15? | Yes |

The owner accepted L11 to L15 on 10 December 2026.
