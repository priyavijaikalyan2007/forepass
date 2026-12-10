<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 55d03efd-f2e9-4df1-a051-8dda62f44f71
Created: 2026
-->

<!-- AGENT: Research step 6 output. At this stage it holds only the plan for the owner to approve. No request has reached knobby.io or the cloud account. Results are added after the owner approves the plan. -->

# ForePass research step 6: live and cloud tracks

- Status: Plan, for approval by the owner. No live system has been contacted
- Date: 9 December 2026
- Research step: 6 of 8, as `specs/design-brief.md` defines it in the section "Research plan"
- Inputs: the design brief, Draft 3, the brief's section "Rules for production safety", `specs/research/01-taxonomy.md` categories 13 to 15, and `specs/research/03-tool-survey.md`
- Next step: research step 7, `07-ai-exploration.md`. It starts after the owner accepts this document

## Purpose

Step 6 studies the live track and the cloud track on knobby.io. The live track sends requests to a deployed service from outside, as an attacker does. The cloud track reads cloud settings through the provider's interfaces.

The step uses only the read-only profile. The decisions of 10 November 2026 renamed the brief's profile `safe` to `read-only`. Every rule of the brief's section "Rules for production safety" applies.

## Scope that the owner must set

The agent does not choose the hosts. Knobby's documentation names these hosts, which the owner confirms or removes:

| Host | Named in Knobby's documents | Environment |
|---|---|---|
| `knobby.io`, `www.knobby.io` | Yes | Owner to confirm |
| `prod.knobby.io` | Yes | Owner to confirm |
| `test.knobby.io` | Yes | Owner to confirm |
| `dev.knobby.io` | Yes | Owner to confirm |
| `auth.knobby.io` | Yes, the identity provider | Owner to confirm |
| `api.knobby.io`, `app.knobby.io`, `apps.knobby.io` | Yes | Owner to confirm |
| `docs.knobby.io`, `mcp.knobby.io` | Yes | Owner to confirm |
| `knobby-io-871965503155.asia-southeast1.run.app` | Yes, a Cloud Run address | Owner to confirm |

Every host in scope gets the read-only profile in this step, including test and development hosts.

The cloud scope is one GCP project. Knobby's script `monitor.sh` names `stellar-zoo-478023-v4`. The owner confirms it.

## Plan

Each phase starts only after the previous one ends. The agent reports the results of phase 1 before phase 2 contacts any host.

| Phase | Tool | What it sends | Limit |
|---|---|---|---|
| 1. Discovery | subfinder, passive sources only | Queries to public sources such as certificate logs. No request reaches knobby.io | One run |
| 2. Transport | testssl.sh | TLS handshakes to port 443 of each host in scope | One host at a time |
| 3. Headers, cookies, and errors | ZAP baseline scan | `GET` requests from a spider, without a login. Passive rules only. Paths that look like logout or delete are excluded | 2 minutes of spidering for each host |
| 4. Exposure | Nuclei, with an approved list of templates | `GET` requests for exposed files, documentation pages, and administration panels | 2 requests each second, one at a time |
| 5. Operations without a token | A small ForePass script | `GET` requests to each operation in the OpenAPI specification, with no token | 1 request each second |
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

## Questions for the owner

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Which hosts are in scope, and which of them are production? | The owner decides. Every host in scope gets the read-only profile |
| Q2 | Is `stellar-zoo-478023-v4` the cloud project, and which way of providing credentials do you choose? | Way 2, impersonation with a one-hour token |
| Q3 | Do you approve the five images and the Nuclei templates release? | Yes |
| Q4 | Do the columns of the authorization matrix that need tokens wait for the build phase? | Yes |
