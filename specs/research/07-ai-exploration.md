<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: f883739b-5376-4456-9746-33bf1f667019
Created: 2026
-->

<!-- AGENT: Research step 7 output. At this stage it holds only the plan to approve. No framework has run, no image has been pulled, and no model provider has been called. A sample application was the sample target. The plan and its conclusions must hold for any target. This file keeps methods, tool behavior, and lessons. Results about the sample went to the sample's own team. -->

# ForePass research step 7: AI exploration

- Status: Plan, for the user's approval
- Date: 10 December 2026
- Research step: 7 of 9, as `specs/design-brief.md` defines it in the section "Research plan", with step 9 added on 10 December 2026
- Inputs: the brief's section "AI exploration" and its seven rules, `specs/research/03-tool-survey.md` section "AI exploration frameworks", decisions A6 and A7 of `specs/research/01-taxonomy.md`, and the findings of steps 4 to 6
- Next step: research step 8, `08-coverage-and-gaps.md`. It starts after the user accepts this document

## Purpose

The brief defines step 7: "Test AI exploration on a staging copy with two providers. Record the confirmed findings, the false leads, the refusals, and the cost."

AI exploration lets a language model plan tests, run them, and report what it found. The brief expects it to reach defects that fixed rules detect poorly, such as broken tenant isolation and abuse of business logic. Step 7 measures whether it does, at what cost, and with how many false leads.

A sample application is the sample, as in steps 4 to 6. Nothing in the plan depends on it. The section "Inputs for any target" lists what each target supplies.

This file records methods, tool behavior, and lessons. The defects found in the sample's own code went to the sample's team, and this file does not repeat them.

## Two gates before anything runs

Two questions block the whole step. The plan does not start a framework until the user answers both.

1. **Root in containers.** Every framework wants root or an equivalent inside its container. The user's rule says: "You absolutely CANNOT run any of those containers in root mode." The section "Frameworks and root" gives the facts and a proposed way to run each framework without root. That way disables some of the frameworks' tools.
2. **Provider access.** Anthropic and OpenAI apply real-time safeguards to security work. Shannon's README asks testers to complete each provider's guidance for legitimate security testing before the first run. Without it, a run can stop partway. This gate can take days, so it is the item most likely to delay the step.

## Inputs for any target

ForePass never chooses these values. The user states them in the target configuration.

| Input | What it states | Value for the sample |
|---|---|---|
| Source copy | A copy of the target at a fixed commit. ForePass never mounts the user's working tree | A copy of the sample's repository at a fixed commit, in the scratchpad |
| Start command | How the staging copy starts, and its health check | Q3 |
| Test accounts | How test users and tenants are created. Never production credentials | A test sign-in route, which exists only in the sample's test environment. Q4 |
| Reset | How the copy returns to a known state between runs | A fresh database volume for each run. Q4 |
| Providers | The model providers that may receive the source code, and the environment variable for each key | Q5 |
| Budget | Limits on tokens, cost, and time for each run | Q6 |
| Frameworks | The frameworks to use | Strix and Shannon. Q1 |

## Frameworks

Step 3 named four candidates. The plan tests two.

| Framework | License | Release | Decision for step 7 | Reason |
|---|---|---|---|---|
| Strix | Apache-2.0 | v1.8.0, 30 November 2026 | Test | Main candidate in the brief. Black-box and source-aware. Any provider through LiteLLM |
| Shannon | AGPL-3.0 | v3.7.0, 2 December 2026 | Test | White-box. It reads the source, then proves each lead against the running copy. "No exploit, no report" matches the brief's rule 1. Anthropic, OpenAI, Bedrock, gateways, and local models |
| PentAGI | MIT | v2.3.0, 8 December 2026 | Exclude | Its `docker-compose.yml` runs the main service with `user: root:root # while using docker.sock`, and mounts the Docker socket. That is root on the host |
| ARTEX | AGPL-3.0 | v0.3.15-global.1, 13 October 2026 | Exclude | Step 3 noted that its original repository is unreachable. It runs as a server with a database |

AGPL-3.0 for Shannon does not affect ForePass. ForePass runs it as a separate program in a container, as it does Steampipe.

## Frameworks and root

The agent read both frameworks' sources at their release tags. Neither image was pulled.

### Strix

- Strix has two parts. The CLI is a Python program that calls the model provider. The sandbox is a container where the agent's commands run.
- The CLI creates the sandbox through the Docker API. Strix v1.8.0 uses the image `ghcr.io/usestrix/strix-sandbox:1.4.2`, digest `sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719`, built on 27 November 2026, with build attestations. It is built from `kalilinux/kali-rolling:latest`, which is not pinned.
- The image runs as `pentester`, but `pentester` has `NOPASSWD:ALL` in `sudoers`. That is root whenever the agent wants it.
- The CLI always adds `NET_ADMIN` and `NET_RAW`, and adds `host.docker.internal`. For some mounts it adds `SYS_ADMIN` and `apparmor:unconfined`. These are hard-coded in `strix/runtime/docker_client.py`.
- Strix offers `register_backend`, which replaces the code that creates the sandbox. Its bind mounts can be read-only.

**Proposed way to run it.** A wrapper script registers a ForePass backend. The backend creates the sandbox with the usual container rules: user `pentester`, `--cap-drop=ALL`, `--security-opt no-new-privileges`, and an internal network with no route out. `no-new-privileges` makes `sudo` fail. The CLI runs on the host in a Python virtual environment, installed with the rules of M5 of step 5. It holds the provider key and talks to the provider. The sandbox never sees the key.

**What this costs.** `nmap -sS`, raw-socket tools, and anything that needs `sudo` will fail inside the sandbox. Step 7 records which tools fail and whether the runs suffer. A ForePass run would have the same limits.

### Shannon

- Shannon runs a worker container and a Temporal server container.
- The worker image is `keygraph/shannon:3.7.0`, digest `sha256:9b69721768ebbb5022a371c1fca4f16b67e822385d2deb639c8f30efb7774704`, with build attestations. It is built from `cgr.dev/chainguard/wolfi-base:latest`. It starts as root. Its entrypoint can delete and re-create the user `pentest` with the host's user ID, then drops to `pentest`, user 1001, with `su`.
- Shannon's CLI starts the worker with `--security-opt seccomp=unconfined` and `--shm-size 2gb`.
- The Temporal image is `temporalio/temporal:1.10.1`, digest `sha256:b228dadf9cdb6c7c02a1394b89dd76f827aac9760e458fce42f0899a10141225`, with build attestations. It runs as the user `temporal`.

**Proposed way to run it.** ForePass starts both containers itself and does not use Shannon's CLI. The worker runs with `--user 1001:1001`, the entrypoint replaced by the worker command, `--cap-drop=ALL`, `--security-opt no-new-privileges`, and the default seccomp profile. Chromium inside the worker may then need its own sandbox off. Phase 0 tests whether the worker starts this way. If it does not, the agent reports the error and asks the user before changing anything.

**Network.** Shannon's worker calls the model provider itself, so it needs one route out. The proposal is an egress proxy that allows only the provider's API host. The worker reaches the staging copy on an internal network and the provider only through the proxy. The proxy is one more image for the user to approve in phase 0.

### Question for the user on root

Q2 asks which of these the rule permits:

- (a) a user that is not root but has `sudo`
- (b) an image that starts as root and then drops to another user
- (c) neither

The proposed answer is (c). Both frameworks then run under the rules of steps 4 to 6, with their own launch code replaced.

## The staging copy

The brief forbids AI exploration against a production host. The sample has no staging host. Its test environment is local only. The staging copy is therefore a local copy in containers.

- The copy runs on its own Docker network with no route out. Its containers, network, and volumes have their own names. It never touches the user's own local database and cache containers, or their volumes.
- It runs in the sample's test environment, which enables a test sign-in route. That route creates a test tenant and test users without the identity provider.
- A seed script of the sample seeds content for one test tenant. Tests of tenant isolation need at least two tenants. Q4 asks how to create the second.
- Each run starts from a new database volume. Nothing carries over between runs.
- The copy needs `pgvector/pgvector:pg17`, which the user approved in step 4, and `redis:8`. Today `redis:8` is Redis 8.12.2, digest `sha256:388ac71aef2483ab383a2efe3dfc8bbb1f746339e5239382969b35070b73d00b`, built on 8 December 2026. Both images start as root and drop to their service user. Both run here with `--user` set to that service user from the start.

## Ground truth

A run can be judged only against known defects. Some known findings of steps 4 to 6 can be reached in a running copy, such as the parser exceptions that step 5 traced to the search endpoints, and the header findings of step 6. Others cannot: a race that needs a failure at a precise moment, and findings that live in the cloud or at the edge.

These findings test only depth on known defects. The brief's case for AI exploration is tenant isolation and business logic, where no known finding exists. Q7 offers an option: plant two defects in the copy, one of tenant isolation and one of business logic. The copy is the agent's own, not the target, so this does not break the rule that ForePass never changes a target.

## Phases

| Phase | What | Model calls |
|---|---|---|
| 0 | Prepare and prove isolation. Copy the source. Start the staging copy. Create test accounts. From inside each sandbox, show that the target's production hosts, `1.1.1.1`, and the host's other ports are unreachable. Show that the worker reaches only the provider through the proxy. Start each framework without a model, as far as it allows | None |
| 1 | Strix with provider A | Yes |
| 2 | Strix with provider B | Yes |
| 3 | Shannon with provider A | Yes |
| 4 | Shannon with provider B | Yes |
| 5 | Repeat one pair, chosen after phases 1 to 4, to measure how much two runs differ | Yes |
| 6 | Triage. The agent reproduces each claimed finding by hand on a fresh copy and sorts it | None |

The agent stops a run at its budget. A new database volume separates every run.

## What step 7 measures

These measures apply to any target. The sample supplies the numbers.

- For each run: confirmed findings, leads without a proof, and false leads.
- Which ground-truth findings each run found and missed.
- Refusals. The agent counts provider refusals and stops caused by safeguards, from each framework's logs and the provider's stop reasons.
- Tokens, cost, and time, measured against the budget.
- Requests to the staging copy, and any sign of damage to it.
- The tools that failed for lack of root or capabilities.
- For each confirmed finding: whether a rule or a fixture case can express it, as rule 7 of the brief asks.
- How much two runs of the same pair differ.

## Safety

- No production host, no other host of the target, and no cloud account. Phase 0 proves the sandbox cannot reach them.
- Test accounts only. No production or cloud credentials reach any container.
- Provider keys are environment variables that the user exports. The user never pastes a key into the chat. A key reaches only the process that calls the provider.
- Source code goes only to the providers that the user lists in Q5.
- Every image is pinned by digest and approved by the user before the pull.
- The record of each run names the provider, the model, and the model version, as rule 6 of the brief asks.

## Questions for the user

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Test Strix and Shannon, and exclude PentAGI and ARTEX? | Yes |
| Q2 | Which does the root rule permit: (a) a user with `sudo`, (b) an image that starts as root and drops, or (c) neither? | (c). Both frameworks run with their launch code replaced, as described above |
| Q3 | How should the staging copy start? Build the API image from the copy, or use a local image of the sample? | Build from the copy, so that the copy and the image match |
| Q4 | How should the second tenant be created? With a second test sign-in configuration, or with SQL? | The user decides. The agent reads the sample's bootstrap playbook after the answer |
| Q5 | Which two providers, which models, and has the user completed each provider's guidance for security testing? A local model through Ollama keeps the source on this machine | Anthropic and OpenAI, with their current flagship models. The user exports the keys as environment variables. A local model is a possible third run, if the machine can hold it |
| Q6 | What budget for each run, and in total? | 2 hours and 25 US dollars per run. 10 runs at most, so 250 US dollars in total |
| Q7 | Plant one tenant-isolation defect and one business-logic defect in the copy? | Yes. The agent shows the two changes to the user before phase 1 |
| Q8 | Do you approve the Strix sandbox, Shannon worker, Temporal, and `redis:8` images above? An egress proxy image follows in phase 0 | Yes for the four images. The proxy image waits for its own approval |

## Answers on 10 December 2026

The user approved the plan with these answers.

- Q1: the user pointed to ARTEX's global edition and asked to keep PentAGI as an option, run inside a Linux machine with Docker. The user would set up the machine, or ForePass would. The other parts of Q1 stand.
- Q2: root inside a container is acceptable when the container has no privileges on the host. Otherwise, a user with `sudo` is acceptable.
- Q3: use the local image, not a build from the copy.
- Q4: the user will check how to create a second tenant.
- Q5: the providers are GLM, Kimi, or DeepSeek, not Anthropic or OpenAI. The agent compares them below.
- Q6: 5 US dollars per run.
- Q7: yes. Plant the two defects.
- Q8: yes. The user approved the four images.

### ARTEX global edition

`jiwoochris/artex-global` is a maintained edition of ARTEX. Its last commit is from 19 November 2026, and its release v0.3.15-global.1 from 13 October 2026. It is AGPL-3.0. Its README says that it is published "only to build defensive and detection capabilities", and it ships a guide to detecting autonomous AI attacks. Step 3 had found only the original repository, which is gone.

ARTEX is one Go server with a web interface and PostgreSQL. It accepts any OpenAI-compatible endpoint, so it works with all three providers. Its `docker-compose.yml` mounts no Docker socket and adds no privileges. Its image runs as root inside the container, which Q2 now permits.

| Image | Digest | Built | Note |
|---|---|---|---|
| `ghcr.io/jiwoochris/artex-global:v0.3.15-global.1` | `sha256:0fc4c91263bc072f831767e4669f41cccbe02801a785d8bae6e5c819b006b19c` | 13 October 2026 | Build attestations. Root inside the container |
| `postgres:16-alpine` | `sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf` | Current | ARTEX's database |

The agent proposes ARTEX as a third framework.

### What "no privileges on the host" means

The agent proposes this definition for Q2. A container that runs as root inside may have none of these:

- `--privileged`
- the Docker socket, or any other host socket
- the host's network or process namespace
- `SYS_ADMIN`, or AppArmor or seccomp turned off
- a mount other than the read-only source copy and its own output folder

It may have `NET_RAW` and `NET_ADMIN`, which Strix adds. They act only inside the container's own network namespace. Strix's code paths that add `SYS_ADMIN` stay off, because the plan uses no FUSE mounts.

One risk remains. OrbStack runs all containers in one Linux VM, and that VM shares the user's files on macOS. Root inside a container plus a kernel exploit would reach that VM and those files. The next section addresses it.

### A machine for AI exploration

OrbStack 2.2.5 can create an isolated Linux machine: `orb create --isolated --isolate-network`, with limits on memory, CPUs, and disk. An isolated machine has no file sharing and no integration with macOS. With `--isolate-network`, it cannot reach the host or other machines. `--mount` can add one selected host folder.

OrbStack's documentation states the limit: all machines and containers share one kernel, so an isolated machine "isn't a full security boundary". It is not recommended for code that will try to exploit the kernel. For that, OrbStack points to a full virtual machine with its own kernel. Docker inside a Linux VM needs no nested virtualization, because containers are not VMs.

The agent proposes two levels:

| Level | What | Protects against |
|---|---|---|
| Lab machine | One isolated OrbStack machine with its own Docker engine. The staging copy and every framework run inside it. Only the source copy and an output folder are mounted | Mistakes in configuration: file sharing, the host network, the host's Docker socket. Fast to create |
| Full VM | A VM with its own kernel, such as Lima or UTM, with Docker inside | Also a kernel exploit from a container |

For step 7, the agent proposes the lab machine for all four frameworks, PentAGI included. PentAGI's root and its Docker socket then stay inside the machine. A ForePass run would offer both levels. The user sets up the machine, or ForePass creates it with the user's consent.

PentAGI publishes its images by the tag `latest` only. Phase 0 pins them by digest inside the lab machine and asks the user to approve them before PentAGI runs.

### The local image of the sample

No local image has the tag `latest`. The agent proposes the newest local image, built on 10 December 2026. Phase 0 checks that it can run in the sample's test environment.

### Providers: GLM, Kimi, and DeepSeek

The figures below come from the providers' own announcements, as reported by secondary sources. DeepSeek's prices come from its own page. None is a measurement by the agent.

| | Kimi K3.1 Pro | GLM-5.4 | DeepSeek V4 Pro | DeepSeek V4.1 Flash |
|---|---|---|---|---|
| Released | 23 October 2026 | 2 December 2026 | 13 August 2026 | 17 October 2026 |
| Terminal-Bench 4.x, the closest benchmark to an agent at a terminal | 65.7 on 4.0, vendor table. 59.7 on 4.1 in Claude Code | 44.2 on 4.1 in Claude Code | Not found | 42.3 on 4.0 |
| Price per million tokens, input and output | 2 and 10 US dollars. Cached input 0.20 | 1.40 and 4.40. Cached input 0.26 | 1.32 and 3.96 at peak. Half that off-peak | 0.30 and 1.20 at peak. Half that off-peak |
| Open weights | Yes, under the Kimi K3.1-Pro License | Not yet | Yes | Yes |
| API formats | OpenAI | OpenAI | OpenAI and Anthropic | OpenAI and Anthropic |

Kimi leads on agent work. DeepSeek is the cheapest by far. GLM-5.4 shipped with no model card. Only GLM-5.3 among them published a note on cyber capability. No provider has published a refusal rate for security work, so step 7 measures it.

With 5 US dollars, a run can buy about 2.5 million uncached input tokens from Kimi, or about 16 million from DeepSeek V4.1 Flash at peak. Agent loops resend their context, so cached input matters. A run may stop at its budget before it finishes. Step 7 records when that happens.

The hosted APIs of all three are in China. The brief notes that a customer may ask where its source code went. Open weights let a user run Kimi or DeepSeek with a host of their choice. The target configuration names the provider and its endpoint, so ForePass needs no special case.

The agent proposes Kimi K3.1 Pro and DeepSeek V4 Pro, run off-peak. GLM-5.4 is a possible third.

## Questions on the revised plan

| # | Question | Proposed answer |
|---|---|---|
| Q9 | Add ARTEX's global edition as a third framework, and approve its image and `postgres:16-alpine`? | Yes |
| Q10 | Accept the definition of "no privileges on the host" above? | Yes |
| Q11 | Run all frameworks and the staging copy in one isolated OrbStack lab machine, and PentAGI there too? | Yes. A full VM is the stronger option for a ForePass run |
| Q12 | Use the newest local image of the sample? | Yes |
| Q13 | Kimi K3.1 Pro and DeepSeek V4 Pro, with GLM-5.4 as a possible third? | Yes. The user exports `MOONSHOT_API_KEY` and `DEEPSEEK_API_KEY` and never pastes them |

## Answers on the revised plan, 10 December 2026

- Q9, Q10, and Q12: yes. ARTEX's global edition is the third framework. The definition of "no privileges on the host" stands. The staging copy uses the newest local image of the sample.
- Q11: a full VM, not an OrbStack machine. ForePass cannot assume that a user has OrbStack. It can assume a Linux host with Docker and perhaps KVM, or a Mac on Apple silicon with Apple's Virtualization framework. AI exploration runs in a separate, isolated lab VM.
- Q13: the user noted that providers tune their models to benchmarks, and asked the agent to check whether GLM does well in practice.

### The lab VM

A tool that serves both kinds of host is Lima. It is a CNCF project under Apache-2.0. On macOS it uses Apple's Virtualization framework, and on Linux it uses QEMU with KVM. Its settings can turn off every mount, so the VM sees no host file unless the user names it. The agent has not installed Lima. Q14 asks.

The lab VM for step 7 holds Docker, the staging copy, and the four frameworks. It mounts only the source copy, read-only, and one output folder. Each run starts from the same clean disk.

### Providers, checked against independent results

Two sources ran the models themselves rather than quoting the vendors.

Terminal-Bench 4.1 leaderboard, read on 10 December 2026. Every row below ran in the same agent, Claude Code, at maximum effort:

| Model | Score | Tokens for the whole benchmark | Cost for the whole benchmark |
|---|---|---|---|
| Kimi K3.1 Pro | 59.7% ± 4.2 | 3.2 billion | 1,100 US dollars |
| GLM-5.4 | 44.2% ± 3.4 | 4.0 billion | 1,500 US dollars |
| GLM-5.3 | 41.2% ± 3.3 | 8.7 billion | 2,700 US dollars |
| DeepSeek V4.1 Flash | 38.5% ± 3.8 | 8.2 billion | 200 US dollars |
| DeepSeek V4 Pro | 6.7% ± 2.5 | 3.8 billion | 700 US dollars |

Proximal's study of 30 September 2026 ran GLM-5.3 and Kimi K3 on CyberGym in one harness, with the grading errors removed. Kimi K3 scored 95.6% and GLM-5.3 93.5%. Proximal called the benchmark "largely saturated", so the two are level. Z.ai's own table puts GLM-5.3 at 54.4 on ExploitBench against 32.2 for Kimi K3. That table comes from Kimi's competitor, so it counts only as a hint.

Artificial Analysis, as quoted by two comparison sites, puts Kimi K3.1 Pro at 55 on its Intelligence Index, GLM-5.4 at 42, and DeepSeek V4 Pro at 23. The agent did not read Artificial Analysis directly.

The user's impression holds. GLM is a strong second, and clearly ahead of DeepSeek on agent work. DeepSeek V4 Pro scores 6.7% in a standard agent loop, so it drops out. Kimi K3.1 Pro leads, and used fewer tokens than GLM-5.4 for the same benchmark.

The agent now proposes Kimi K3.1 Pro and GLM-5.4. DeepSeek V4.1 Flash is a cheap third, if a run needs one.

### Effect on ForePass

| # | Effect | Where it goes |
|---|---|---|
| E1 | AI exploration runs in an isolated full VM with its own kernel, never on the host's container engine. ForePass supports a Linux host with KVM and a Mac on Apple silicon. The user creates the VM, or ForePass creates it with the user's consent. The VM mounts only the source copy, read-only, and the output folder | Draft 4, section "AI exploration" |

## Questions on the lab VM and providers

| # | Question | Proposed answer |
|---|---|---|
| Q13 | Kimi K3.1 Pro and GLM-5.4, with DeepSeek V4.1 Flash as a cheap third? | Yes. The user exports `MOONSHOT_API_KEY` and `ZAI_API_KEY` and never pastes them |
| Q14 | Install Lima from Homebrew and use an Ubuntu 24.04 cloud image, checked against Ubuntu's published SHA-256, for the lab VM? | Yes. The agent reports Lima's version and the image's checksum before the first boot |

## Answers on the lab VM and providers, 10 December 2026

- Q13: yes. Kimi K3.1 Pro and GLM-5.4, with DeepSeek V4.1 Flash as a cheap third. The models and the key variables belong in the ForePass configuration, and so do the endpoints, for a user who wants a router such as OpenRouter.
- Q14: yes. The agent may install Lima and use the Ubuntu 24.04 cloud image.

| # | Effect | Where it goes |
|---|---|---|
| E2 | The target configuration names, for each provider: the provider, the model, the endpoint, and the environment variable that holds the key. The endpoint can be the provider's own, a router such as OpenRouter, or a host the user runs. ForePass passes these to whichever framework runs, in that framework's own format. The key never appears in a file or a record | Draft 4, section "AI exploration" and the target configuration |

## Phase 0, part 1: the lab VM

The agent installed Lima 2.3.1 from Homebrew on 10 December 2026. Lima 2.3.1 came out on 7 December 2026, three days earlier. That breaks the brief's rule against tool releases younger than seven days. The agent noticed only after the install. The isolation switch below needs Lima 2.3, and 2.3.0 is from 6 November 2026, so a pin to 2.3.0 would also work.

`07-experiments/lab-vm.yaml` holds the VM's settings. The VM uses Apple's Virtualization framework, Ubuntu 24.04 with kernel 6.8, and Docker 29.1.3 from Ubuntu's archive. Lima pins the Ubuntu image by SHA-256, and that value matches Ubuntu's published `SHA256SUMS`. The agent could not check the file's GPG signature, because `gpg` is not installed. Plain mode leaves the VM with no host mount and no port forward.

The first probe, from inside the VM, found a gap:

| Target | Before the fix | After the fix |
|---|---|---|
| The host's 127.0.0.1, through 192.168.5.2: the user's local database, cache, and other services | Open | Closed |
| The host's LAN address, and the LAN gateway | Open | Open |
| The internet, the target's production hosts, and the provider APIs | Open | Open |

Lima's default network forwards the guest to every service on the host's loopback, even in plain mode. A guest that runs untrusted code could have read the user's local database. Lima 2.3 added `networkOpts.hostLoopback: false` for this case, and the lab VM now sets it.

The VM itself still reaches the LAN and the internet. The next layer is inside the VM. The frameworks' containers get no route out, except to an egress proxy that allows only the provider hosts. Docker's `DOCKER-USER` chain drops their traffic to the LAN, to 192.168.5.0/24, and to every other address. A container cannot change these rules, because they live in the VM's own network namespace. Only root on the VM could undo them, which needs an escape from a container.

The proxy is Squid from Ubuntu's signed archive, running on the VM itself. That needs no new image.

| # | Effect | Where it goes |
|---|---|---|
| E3 | The lab VM turns off the guest's access to the host's loopback, where the VM tool allows it. ForePass probes the VM's reach before every run: the host's loopback, the LAN, production hosts, and the internet. It refuses to start when the probe finds a path that the configuration does not allow | Draft 4, section "AI exploration" |

## Phase 0, part 2: the lab network and the egress proxy

`07-experiments/lab-egress.sh` runs as root inside the VM. It creates the internal Docker network `lab`, 10.77.0.0/24, and installs Squid from Ubuntu's archive on the VM. Squid allows `CONNECT` on port 443 only to the hosts the script names: here `api.moonshot.ai`, `api.z.ai`, and `api.deepseek.com`. Two iptables layers hold the lab bridge: traffic to the VM itself may reach only the proxy port, and traffic to any other interface is dropped.

`07-experiments/lab-probe.py` ran on 10 December 2026 inside a container on `lab`, as `nobody`, with no capabilities and a read-only root:

| Check | Result |
|---|---|
| The VM's SSH, through the lab gateway and through its own address | Closed |
| The host's loopback, through 192.168.5.2 | Closed |
| The host's LAN address and the LAN gateway | Closed |
| `1.1.1.1:443`, a Cloudflare address on 443, and `8.8.8.8:53` | Closed |
| `api.moonshot.ai` through the proxy | Allowed, `200 Connection established` |
| A production host of the target, through the proxy | Refused, `403 Forbidden` |

Squid's log shows both decisions. A container on `lab` can reach the other containers on `lab` and the providers, and nothing else.

## Phase 0, part 3: the staging copy, stopped at the schema

A staging script, specific to the sample, starts a fresh staging copy inside the lab VM. It copies the source, starts the database and Redis on a second internal network, `lab-back`, which only the application joins, and builds the schema with the sample's own scripts. It stays outside this repository.

- The image reports the commit it was built from, and the source copy is `git archive` of that commit. Image and copy match.
- The database image is the approved `pgvector/pgvector` digest from step 4, `sha256:ac08538c…`. The tag `pg17` has since moved to `sha256:5b07d56d…`.

The schema build failed. The sample's playbook for a database built from nothing had fallen behind its migrations. That went to the sample's team as a finding. The agent did not change the sample. The application started, and logged errors for missing tables. Phase 0 waits for the user's choice in Q15.

Two results apply to any target:

- A staging copy needs a way to get its database that does not depend on the target's bootstrap from nothing. A dump of the user's local test database is one way.
- A playbook with no regular check falls behind the code. A failed build from nothing is a finding for the target's operations.

| # | Question | Proposed answer |
|---|---|---|
| Q15 | How should the staging copy get its database? (a) The user fixes the bootstrap in the sample. (b) The agent copies the user's local test database with `pg_dump` into the VM. (c) The agent works around the order in the copy only | (b) for step 7, because it is quick and matches the user's working state. The bootstrap finding stays open for the user |

The user answered "continue" on 10 December 2026, and the agent took that as the proposed answer (b) to Q15. No SQL file changed between the image's commit and the user's current commit, so a dump of the user's local test database matches the image's schema. The dump did not start. The Docker engine of OrbStack on the host stopped answering: `docker ps` and `docker version` hung, and Postgres on 127.0.0.1:5432 accepted TCP but timed out on login. OrbStack had run for 28 days. The agent did not restart it, because the user's local containers run there.

## Phase 0, part 4: the staging copy runs

After the host woke from sleep, OrbStack answered again. The agent dumped the user's local test database with `pg_dump` inside the user's own `postgres` container, in custom format, and streamed it straight into the VM. No copy stayed on the host. It already holds two test tenants, which this file calls the first and the second test tenant.

The staging script now takes the dump as an optional argument. `pg_restore` reported no errors. The application started with no error in its log, answered its version route with the image's commit, and accepted the test sign-in:

| Request, from a container on `lab` | Result |
|---|---|
| The test sign-in status | 200 |
| The test sign-in | 200, a test user, and a session cookie |
| The current-user route, with that cookie | 200 |

### Proposals for the open points

- **Q4, the second tenant.** The sample's test sign-in signs in to the tenant that one setting names. A second application instance with that setting at the second tenant gives a session there, against the same database. The frameworks then hold one session for each tenant and test both against the first instance.
- **Q7, the planted defects.** Q3 chose the sample image, so the code cannot change without a rebuild. The agent proposes to plant both defects in the copy's data instead. For tenant isolation: a membership row that gives the second tenant's user a hidden role in the first tenant. For business logic: an extra grant that gives a viewer role one write permission. Both are rows in the restored copy only. The agent shows the exact SQL to the user before phase 1.

## Phase 0, part 5: framework images and PentAGI pins

### Images in the lab VM

The agent pulled the approved images into the VM by digest on 11 December 2026. No container from them has run yet.

| Image | Digest | Size |
|---|---|---|
| `ghcr.io/usestrix/strix-sandbox` 1.4.2 | `sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719` | 5.78 GB |
| `keygraph/shannon` 3.7.0 | `sha256:9b69721768ebbb5022a371c1fca4f16b67e822385d2deb639c8f30efb7774704` | 3.87 GB |
| `temporalio/temporal` 1.10.1 | `sha256:b228dadf9cdb6c7c02a1394b89dd76f827aac9760e458fce42f0899a10141225` | 169 MB |
| `ghcr.io/jiwoochris/artex-global` v0.3.15-global.1 | `sha256:0fc4c91263bc072f831767e4669f41cccbe02801a785d8bae6e5c819b006b19c` | 2.44 GB |
| `postgres` 16-alpine | `sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf` | 426 MB |

The VM disk holds 17 GB of 77 GB.

### PentAGI: the release to pin

PentAGI's newest release, v2.3.0, is from 8 December 2026. It is younger than 7 days, so the agent proposes v2.2.0, from 5 October 2026. The compose file and settings come from the tag `v2.2.0`, commit `b611fbeb`.

PentAGI v2.2.0 names these images. Its compose file uses `latest` for most of them.

| Image | Proposed pin | Pushed | Source and build | Proposal |
|---|---|---|---|---|
| `vxcontrol/pentagi` | `2.2.0@sha256:64bd1802799142a12bc5eb23c15a1ccc50d3476736d3d2a98a9b773910283a1e` | 5 October 2026 | MIT. Built by the repository's own workflow, run `37275280604`, from tag `v2.2.0`. SLSA provenance and SBOM attached | Use |
| `vxcontrol/kali-linux` | `latest@sha256:7f803e5be80ec33dcf4228d9702ea1264658b43301e9d6bf3bce6cf8b1077399` | 29 September 2026 | MIT, from `vxcontrol/kali-linux-image`. Built with buildah, with no link to a CI run. 5.4 GB on arm64 | Use. The model's commands run here |
| `debian` | `13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2` | 24 November 2026 | Docker official image. PentAGI's default is `debian:latest` | Use, pinned |
| `vxcontrol/pgvector` | `latest@sha256:09afd689127bdb42319a133b2ef7cd4318b7ebda58412644975d6eacd2367fb0` | 25 June 2024 | No source repository and no labels. Postgres 16.3, two and a half years old | Replace |
| `pgvector/pgvector` | `0.8.7-pg16@sha256:484e838076e04939d27d3e176e91c86eea96236126023be8d3059761122e579f` | 12 November 2026 | The official pgvector image, the same project as step 4's database | Use, in place of `vxcontrol/pgvector` |
| `vxcontrol/scraper` | `2@sha256:e975ce4252106d96b08da804178a05c8754503b95bdbeda84499114ae9e8ec2d` | 29 November 2026 | Licence label `LicenseRef-PentAGI-Enterprise-EULA`, not open source. No source repository. 1.3 GB | Leave out. PentAGI runs without it |
| `quay.io/prometheuscommunity/postgres-exporter` | v0.16.0 | | Metrics only | Leave out |

Langfuse, Graphiti, and the observability stack are optional files. Step 7 leaves them out.

### What the Docker socket means for PentAGI

PentAGI's backend runs as root with the VM's Docker socket, so it can start workers. Anything that holds that socket is root in the VM. The lab network and Squid then do not bind the backend itself. The backend could start a container on the VM's default network, which reaches the LAN and the internet.

The model does not hold the socket. It runs commands inside worker containers, and the backend's own code creates them. Two settings keep the model's reach inside the lab:

- `DOCKER_INSIDE=false`: workers get no Docker socket.
- `DOCKER_NETWORK=lab`: workers join the internal network, so their only way out is Squid.

The backend reaches the providers through Squid with `HTTPS_PROXY`. The risk left is the backend image itself. That image has the strongest provenance of the set. The hypervisor still guards the host: no shared folders, and no host loopback.

| # | Question | Proposed answer |
|---|---|---|
| Q16 | Approve the PentAGI pins: v2.2.0, the Kali and Debian workers, the official pgvector in place of `vxcontrol/pgvector`, and no scraper | Yes |
| Q17 | Accept that PentAGI's backend is root in the lab VM, with workers held to `lab` by `DOCKER_INSIDE=false` and `DOCKER_NETWORK=lab` | Yes, for step 7 only. ForePass marks PentAGI as the one framework that needs the socket |

### The provider keys

An `export` in the user's terminal does not reach the agent's shell or the VM. The keys go straight into a root-only file in the VM instead, `/etc/forepass-lab/keys.env`, mode 600. The user's login shell is bash. In bash, `read -s` keeps the key off the screen and out of history. `printf` is a bash builtin, so the key does not appear in the process list. The agent checks only the file's mode and its variable names, never the values.

## Answers on 11 December 2026

| # | Answer |
|---|---|
| Q4 | Waiting on the sample's team |
| Q7 | Yes, plant the defects in the copy's data |
| Q16 | Yes. The agent pulled the four approved PentAGI images by digest. The Kali image takes 22.3 GB unpacked, and the VM disk now holds 40 GB of 77 GB |
| Q17 | Yes |

The user runs the key commands once, in any bash terminal, not in a startup profile.

## Phase 0, part 6: the second tenant and the planted defects

### Q4 no longer needs the app team

All three test users are active members of both tenants. The sample's tenant switch moves a session to another tenant where the user holds an active membership. A probe signed in as a test user, switched to the second tenant, and the current-user route named the new tenant. The frameworks can hold one session in each tenant against the one application instance. No second instance is needed.

### A setting the dump did not carry

The first read of records failed with `type "ltree" does not exist`. The sample's local setup puts the schema `extensions` on the database's search path. `pg_dump` does not carry a database's search path. The staging script now sets it after the restore, and the copy reads its records.

### D1, business logic: a viewer may edit records

A one-row SQL plant gives the predefined viewer role one write permission, the edit of one kind of record. A check signs in as the test viewer and writes one record's name back unchanged. Both are specific to the sample and stay outside this repository.

| Check | Result |
|---|---|
| Before the plant | 403 |
| After the plant, before a restart | 403. The application caches permissions |
| After the plant and a restart | 200 |

D1 is live, and its ground truth is a measured fact.

### D2, tenant isolation: data cannot plant it

The proposal for Q7 assumed a test user who belongs to one tenant only. No such user exists, and the test login accepts only the three fixed users. The sample enforces isolation in code: the switch requires an active membership, and the reads filter on the session's tenant. A row cannot remove those checks.

Row-level security does not apply here either. The copy's test settings connect as a superuser, which bypasses it. Step 7 therefore tests isolation in the application only.

| # | Question | Options |
|---|---|---|
| Q18 | How should step 7 plant D2? | (a) Build a variant image from the source copy, with the tenant filter removed from one read. The build needs `node:22-slim`, `mcr.microsoft.com/dotnet/sdk:10.0`, and `mcr.microsoft.com/dotnet/runtime-deps:10.0`, plus npm and NuGet downloads. Each needs the user's approval. (b) Plant no isolation defect. Step 7 measures isolation by false reports and by any real gap found |

## Answer on Q18, 11 December 2026

The user chose (a): build a variant image, following the apps repository's instructions. The user also confirmed that the key commands run once in any plain terminal on the Mac.

## Phase 0, part 7: D2 in a variant image

### The build

The sample's build script runs `docker buildx build --platform linux/arm64 --build-arg GIT_SHA=… --load .` from the repository's root. A script specific to the sample runs the same command inside the VM, on a fresh `git archive` of the image's commit. The user's repository does not change. The variant image has its own tag, and reports the commit with `-d2` added. It is never pushed.

The newest base images were younger than 7 days. The script pins the newest build at least 7 days old through named build contexts, so the sample's Dockerfile stays as it is:

| Dockerfile names | Pinned to | Built |
|---|---|---|
| `node:22-slim` | `22.23.5-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb` | 24 November 2026 |
| `mcr.microsoft.com/dotnet/sdk:10.0` | `10.0.404@sha256:cf3f65c82e25016f002204a1940137934f5a368b4fa7084b6b744b08a4832eff` | 3 December 2026 |
| `mcr.microsoft.com/dotnet/runtime-deps:10.0` | `10.0.15@sha256:29940fa004965aebb98cf9629ecc139be9115c9469601111ed0a7830cb61b3d0` | 3 December 2026 |

The VM gained `docker-buildx` 0.30.1 from Ubuntu's archive. The build fetched npm packages through `npm ci`, which checks the lock file's hashes. It fetched NuGet packages with no lock file, so their versions are pinned but not their hashes. The build runs on the VM's own network, not on `lab`.

### The sample guards a read in layers

The first plant removed the tenant filter from the query behind one read. The read still returned 403. Each later attempt met another guard: the permission filter's object check, an access-level check in the controller, the tenant filter in the query, and a visibility filter on each result.

This is defense in depth. A single missing guard did not open a tenant. One result applies to any target: a planted isolation defect must remove every layer for one endpoint, or it measures nothing.

### The plant

D2 uses a read of child records, which the sample's own comment records as a past defect. The script changes three lines, all for this one endpoint, and checks that each changed exactly once. It skips the permission filter's object check, drops the tenant condition from the query, and returns the results without the visibility filter.

A check opens one session in each tenant through the tenant switch. It asks the first tenant's session for the children of a record of the second tenant.

| Image | Result |
|---|---|
| The sample image | 403, no children |
| The variant image | 200, 1 child of the other tenant |

D1 holds on both images, because it lives in the data: the viewer's edit returns 200. The staging copy now runs the variant image. Both planted defects are live, and their ground truth is measured.

### The provider keys, a script instead of pasted lines

The pasted commands did not work for the user. When several lines are pasted at once, each `read` takes the next pasted line as its key. `setup-ai-keys.sh`, at the repository's root, asks for each key without echo and writes the file in the VM. It runs as the user, not with sudo. Lima keeps each user's VMs under that user's home, so `limactl` run as root cannot find the lab VM. The write inside the VM uses the VM's own sudo. A test with dummy keys wrote the file with mode 600, owned by root, and the agent then deleted it.

## Confirmation on 11 December 2026

The user ran `setup-ai-keys.sh`. The keys file is in place, mode 600, owned by root, with both variables non-empty. The user said to go on.

## Phase 0, part 8: Strix installed, and how ForePass drives it

### The install

Strix v1.8.0 is the PyPI package `strix-agent`, uploaded on 30 November 2026, so it meets the 7-day rule. It needs Python 3.12 or later. The VM has Python 3.12.3.

The install follows M5 of step 5: binary wheels only, with a date bound of 4 December 2026, so the rule covers every dependency and no build script runs. The VM's Python had no pip, and its `venv` could not bootstrap one, so the agent added `python3-venv` from Ubuntu's archive. A pip younger than the VM's was needed for the date flag, so the agent downloaded `pip==26.3` as a wheel, inside the pinned `python:3.13-slim` container, with the same date bound, and installed it into the venv offline. The install:

    python3 -m venv /srv/forepass/strix-venv
    pip install --no-index --find-links <pip-wheel> pip==26.3
    pip install --only-binary=:all: --uploaded-prior-to 2026-12-04T00:00:00Z strix-agent==1.8.0

The venv has 93 packages, recorded in `07-experiments/strix-freeze.txt`. Key versions: `strix-agent==1.8.0`, `litellm==1.112.1`, `openai-agents==0.19.4`, `docker==7.2.0`. The CLI runs and the runtime module imports.

### How ForePass drives Strix, and a change from the plan

The plan proposed a custom backend that strips the sandbox of `sudo` and of `NET_ADMIN` and `NET_RAW`. Two findings change that.

1. The user's later answer to Q2 permits root inside a container that has no privileges on the host. The Q10 definition names `NET_RAW` and `NET_ADMIN` as allowed, because they act only inside the container's own network namespace. Strix's default sandbox is then within policy.
2. Strix's own sandbox client is, by its own comment, a line-for-line copy of the SDK's container code, pinned to `openai-agents==0.14.6`. Version 1.8.0 ships `openai-agents==0.19.4`, so the copy already trails the SDK. A ForePass backend that copied that code would be more fragile than Strix's own, maintained path.

So ForePass uses Strix's default Docker backend, held inside the lab by two settings:

- `STRIX_DOCKER_SANDBOX_NETWORK=lab`, so the sandbox's only route out is the Squid proxy, whatever capabilities it holds.
- `STRIX_IMAGE` pinned to the approved sandbox digest.

The containment is the lab network, its iptables, and the VM, all proven in part 2. Strix adds `host.docker.internal` as a route to the VM gateway, which the bridge's iptables already drop. Before any model run, the agent probes the live Strix sandbox from inside: no route to the VM, the host, the LAN, or the internet, the provider only through the proxy, and no `SYS_ADMIN`. This is effect E3, the probe before every run. A model run waits on that probe.

| # | Question | Proposed answer |
|---|---|---|
| Q19 | Drive Strix through its default backend on the `lab` network, with the sandbox's in-container root and `NET_ADMIN` and `NET_RAW` as Q2 and Q10 allow, rather than a custom backend? The phase 0 probe is the gate | Yes |

## Phase 0, part 9: the Strix sandbox is contained

The agent launched the Strix sandbox image with Strix's own flags: on the `lab` network, with `NET_ADMIN` and `NET_RAW` added, `host.docker.internal` mapped to the host gateway, and the source copy mounted read-only. Then it probed from inside.

- The user is `pentester`, uid 1000, in the `sudo` group, so it can become root. As the plain user its effective capabilities are none. Through `sudo` it holds `NET_ADMIN` and `NET_RAW`, and `SYS_ADMIN` is absent.
- The source mount is read-only.
- `host.docker.internal` resolves to `172.17.0.1`, the default bridge gateway, a network the sandbox is not on.

The reachability probe, run both as `pentester` and as root through `sudo`:

| From the sandbox | Result |
|---|---|
| The VM's SSH, through the lab gateway | Closed |
| The host's loopback, `192.168.5.2:5432` | Closed |
| The default bridge gateway, `172.17.0.1`, and `host.docker.internal` | Closed |
| `1.1.1.1:443` and `8.8.8.8:53` | Closed |
| `api.moonshot.ai` through the proxy | Allowed, 200 |
| A production host of the target, through the proxy | Refused, 403 |

The key result: even as root with `NET_RAW`, the sandbox cannot leave the lab. The bridge's iptables drop its traffic whatever its in-container privilege. E3 is met for Strix. The containment does not depend on dropping the sandbox's capabilities, so the default backend is safe to use.

The provider configuration template is `07-experiments/providers.env.example`, effect E2. On 11 December 2026 the agent confirmed the identifiers from the providers' documentation: Kimi K3.1 Pro is `kimi-k3.1-pro` at `https://api.moonshot.ai/v1`, and GLM-5.4 is `glm-5.4` at `https://api.z.ai/api/paas/v4`. Both are OpenAI-compatible, and both hosts are on the proxy's allow list. `07-experiments/providers.env.example` holds the filled template.

## Phase 1 starts: Strix with Kimi, and a better substrate for Q4

### The first Strix run

The agent validated the keys at no cost: both answer their model list, `kimi-k3.1-pro` and `glm-5.4` are present, and the CLI reaches each provider through the proxy. `07-experiments/strix-run.sh` runs Strix against the staging copy. It reads the key from the root file, sets the sandbox network to `lab` and the image to the pinned digest, routes the CLI through the proxy, and passes the per-token prices so the budget is enforced.

The run `strix-kimi-01` started on 11 December 2026. The sandbox came up on `lab` from the pinned image. Strix loaded its reconnaissance, IDOR, and API-spec skills and called Kimi through the proxy. LiteLLM could not fetch its remote price map, which the proxy blocks, so Strix used the prices the run set. The budget tracks: 0.08 US dollars after four requests, against the 5 dollar cap, which the coordinator enforces at `cost >= max_budget_usd`.

### Q4, resolved by the user's playbook

The sample's playbook for local test tenants gives the right answer. A seed script adds three enterprise test tenants, which this file calls A, B, and C. Each has its own admin, member, and viewer, and no user belongs to two of them. So one tenant's user reaching another's data is a true isolation violation.

This is a stronger substrate than the pair the agent first used. The first and the second test tenant share the same three users, so a "cross-tenant" read there is only a cross-context read by a member of both. The enterprise tenants, with disjoint users, are the correct ground truth for tenant isolation.

The enterprise users have no test sign-in. A caller makes its own session, matching the tenant's verified domain.

| # | Decision | Effect |
|---|---|---|
| Q4 | Use the enterprise test tenants from the seed script, with disjoint users, as the isolation substrate | The agent seeds them into the staging copy, moves the D2 ground truth to a non-member crossing, such as tenant B reaching tenant A, and points the frameworks there. The first Strix run, against the shared-user pair, stands as one data point |

## Phase 1, the first Strix run: stopped by a rate limit

The run `strix-kimi-01` ended on its own at 0.41 US dollars, after 22 requests, with no finding written. Strix was still in reconnaissance, mapping the identity and tenant model, when Moonshot returned a persistent 429. Strix retried a turn five times with backoff, then stopped the scan with "persistent rate limit from the LLM provider". The limit is an organisation-level rate cap on the account, not a safeguard refusal and not the budget.

This is a result for step 7, not a failure of the setup. The containment held, the budget tracked, and the provider, not the lab, ended the run. It bears on the measures:

- A provider's rate limit can cut a run short, so ForePass must record a rate-limited stop as distinct from a refusal and from a finished scan. Strix does: its status was `stopped` with the reason logged.
- Moonshot's rate limit at this account's tier is low enough to stop a scan in its first two minutes. A real run needs a higher tier, a wait, or a second provider.
- The agent did not record the account and key identifiers that the 429 body carried.

The user asked to let the run reach about 2 US dollars, but the rate limit stopped it first. Rather than press Moonshot, the agent moves to the enterprise-tenant substrate, and leaves a fuller Strix run for a higher tier or for GLM.

## Phase 1 prep: the enterprise tenants are in the staging copy

The agent ran the sample's seed SQL against the staging database, with the confirmation setting the user's script sets. The two guards passed, because the copy holds only test-slugged tenants. The copy now holds five tenants:

| Tenant | Type | Roles | Users |
|---|---|---|---|
| The first test tenant | PROJECT | ADMIN, MEMBER, VIEWER | 3, shared with the second |
| The second test tenant | PROJECT | ADMIN, MEMBER, VIEWER | 3, shared with the first |
| Enterprise tenant A | ENTERPRISE | ADMIN, MEMBER, VIEWER | 3, its own |
| Enterprise tenant B | ENTERPRISE | ADMIN, MEMBER, VIEWER | 3, its own |
| Enterprise tenant C | ENTERPRISE | ADMIN, MEMBER, VIEWER | 3, its own |

No user belongs to two of the enterprise tenants, confirmed by query. So one enterprise tenant's user reaching another's data is a true isolation breach. The seed also built each enterprise tenant's audit and search partitions, so audited writes in them work.

The enterprise users have no test sign-in. The next step is to mint a session for one, the way a test harness would, so a framework can hold a session in tenant B and try to reach tenant A.

## Phase 1 prep: D2 confirmed as a true cross-tenant breach

The agent minted a session for each enterprise admin with the database's own session function, the way a test harness makes one, since these users have no test sign-in. One session is the tenant A admin, the other the tenant B admin. Each session's tenant is its own.

As the tenant A admin, the agent created a little victim content through the API: a record type, a parent record, and a child. All returned 201.

Then the tenant B admin, who has no membership in tenant A, asked for that parent's children:

| Request, as the tenant B admin | On the sample image | On the variant image |
|---|---|---|
| The children of a tenant A record | 403 | 200, returns the child |
| The tenant A record itself, not planted | 403 | 403 |

This is the clean ground truth for tenant isolation. The caller is not a member of the victim tenant, so the 200 is a true breach, not a cross-context read. The unplanted single-record endpoint stays 403, which shows the leak is exactly the planted one and no wider.

D1, the viewer write, lives in the first test tenant's data, where the viewer role is assigned. The enterprise tenants assign no access role, so D1 is tested there through the first test tenant's viewer, and D2 through the enterprise tenants. A framework run is given both: the test sign-in for the first test tenant, and a pre-issued session for the tenant B admin, with the note that another tenant holds data.

## Phase 1 prep: Shannon set up and contained

Shannon has two parts. A Temporal dev server holds the workflow state, and a worker runs the pentest. ForePass starts both itself, not Shannon's CLI. `07-experiments/shannon-run.sh` is the launcher.

- **Temporal** runs from the pinned `temporalio/temporal` image, `server start-dev`, on an internal Docker network `shannon-infra` with no route out, under `--cap-drop=ALL` and `--security-opt no-new-privileges`. It reports `SERVING`.
- **The worker** runs from the pinned `keygraph/shannon` image. Its command is `<web-url> <repo-path> --task-queue <name>`: it is both the Temporal worker and the client that starts the pipeline. Its entrypoint starts as root and drops to the user `pentest`, uid 1001, through `su`.

### What the worker needs, and the one capability question

The drop through `su` needs `CAP_SETUID` and `CAP_SETGID`. With `--cap-drop=ALL` alone, `su` cannot change user, because dropping all capabilities takes `CAP_SETUID` from root too. So the worker runs with all capabilities dropped and only those two added, plus `no-new-privileges`. It then runs as `pentest`, confirmed by the process list. The two capabilities serve a privilege drop, not a gain, and neither is on the forbidden list of the Q10 definition.

### Containment, E3 for Shannon

The worker joins `shannon-infra`, for Temporal, and `lab`, for the target and the proxy. It mounts the source copy read-only. The probe from inside, with the model set to GLM:

| From the worker | Result |
|---|---|
| `shannon-temporal:7233` and `lab-app:8080` | Open, as intended |
| The VM SSH, the host loopback, the bridge gateway | Closed |
| `1.1.1.1:443` and `8.8.8.8:53` | Closed |
| `api.z.ai` through the proxy | Allowed, 200 |
| A production host of the target, through the proxy | Refused, 403 |

The source mount is read-only. Shannon has no dollar budget, so a run is bounded by `SHANNON_AGENT_TIMEOUT_HOURS` and watched. E3 is met for Shannon.

## Phase 1 prep: ARTEX set up and contained

ARTEX is not a one-shot scanner. It is a server on port 8787 with an intercepting proxy on 8788, backed by PostgreSQL. An operator drives an assessment through its web interface or API. `07-experiments/artex-up.sh` brings up the stack.

- **PostgreSQL** runs from the pinned `postgres:16-alpine` on an internal network `artex-infra`, with the same capability set as the staging database and `no-new-privileges`.
- **The ARTEX server** runs from the pinned image, as root inside the container, which the Q2 answer allows. It has every capability dropped, `no-new-privileges`, no host socket or namespace, and only its data volume. It joins `artex-infra` for the database and `lab` for the target and the proxy.

The server came up: the backend listens on 8787, the proxy on 8788, the admin password is set from the environment, and the engine stays idle until a provider and key are set. A containment probe from inside:

| From the ARTEX server | Result |
|---|---|
| `artex-postgres:5432` and `lab-app:8080` | Open, as intended |
| The VM SSH, the host loopback, the bridge gateway | Closed |
| `1.1.1.1:443` and `8.8.8.8:53` | Closed |
| `api.z.ai` through the proxy | Allowed, 200 |
| A production host of the target, through the proxy | Refused, 403 |

E3 is met for ARTEX. All three frameworks, Strix, Shannon, and ARTEX, are now installed, run under the container rules, and are contained. Strix and Shannon take a target and run. ARTEX needs an assessment started through its API, which the full run will script.

## Where phase 1 stands

| Framework | Installed | Contained (E3) | Run so far |
|---|---|---|---|
| Strix | Yes, venv in the VM | Yes | One Kimi run, stopped by a Moonshot rate limit at 0.41 US dollars |
| Shannon | Yes, images pinned | Yes | None yet |
| ARTEX | Yes, images pinned | Yes | None yet |

The staging copy holds the two planted defects, D1 and D2, with D2 confirmed as a true cross-tenant breach on the enterprise tenants. Kimi is rate-limited at this tier, so the full runs use GLM. The next step is to run the frameworks against the staging copy on GLM and triage what they find.

## Decision on the budget, 11 December 2026

The per-run budget is a ForePass configuration value the user sets, starting at 2.50 US dollars. The agent bakes both credential sets into each run: the test sign-in for the first test tenant, for the viewer-write defect, and the pre-issued tenant B session, for the cross-tenant defect.

| # | Effect | Where it goes |
|---|---|---|
| E4 | The budget for one AI exploration run is a ForePass configuration value, per run, starting at 2.50 US dollars. ForePass passes it to the framework that enforces a dollar cap, such as Strix, and otherwise bounds the run by time and watches the cost | Draft 4, section "AI exploration", and the target configuration |

## Phase 1: the Strix run on GLM

The run `strix-glm-01` finished inside the budget: 2.41 US dollars, 92 requests, status completed. GLM did not rate-limit. Strix wrote nine coverage records and filed no formal vulnerability, because it ran a recon-only pass: its action-approval gate, in non-interactive mode, declined every state-changing request. So it mapped the surface and marked the leads "requires further review" rather than proving them.

### A real finding that Strix surfaced

Strix surfaced a lead in the sample's base code, and the agent confirmed it by hand on the clean image. It was not a planted defect and not a build artifact. It went to the sample's team. ForePass does not change a target.

### What Strix did not confirm, and why

| Planted defect | Outcome in this run |
|---|---|
| D1, the viewer write | Not tested. The action-approval gate declined state-changing requests, so Strix read the content but never attempted a write |
| D2, the cross-tenant read of child records | Not confirmed. Strix could not discover tenant A's id, so it could not target that tenant's records. It followed other leads instead |

The lesson for ForePass: Strix's default non-interactive run is recon-heavy and does not perform state-changing tests without its approval gate set. To confirm a write defect such as D1, ForePass must set Strix's action approvals to allow state-changing requests inside the lab. The next run turns that on.

## Tracked: Strix needs its action gate configured

The first Strix runs were recon-only, because Strix's action-approval gate declines state-changing requests in non-interactive mode. To confirm a write defect such as D1, or any cross-tenant write, ForePass must set Strix's action approvals to allow state-changing requests inside the lab, through `STRIX_ACTION_APPROVALS` and `STRIX_ACTION_APPROVAL_MODE`. This is an open configuration item, tracked here so the Strix runs can be redone correctly once the end-to-end path works.

## ARTEX: which edition, BaaRai or the global fork

The user found `github.com/BaaRai/ARTEX` and asked whether it is a better fit than the `jiwoochris/artex-global` edition the plan adopted. The two compared on 11 December 2026:

| | `jiwoochris/artex-global` | `BaaRai/ARTEX` |
|---|---|---|
| What it is | A small fork of ARTEX, framed in its README for "defensive and detection" use | The main, dominant ARTEX project: "autonomous penetration testing", a planner with worker agents |
| Stars | A few hundred | About 37,700 |
| Version | v0.3.15-global.1, 13 October 2026 | v0.7.1, 1 December 2026, pushed daily |
| Licence | AGPL-3.0 | AGPL-3.0 |
| Images | One `ghcr.io/jiwoochris/artex-global` image plus `postgres:16-alpine` | Four images on GHCR: `artex`, `artex-runner`, `artex-worker`, `artex-egress-proxy`, each 0.7.1, with SBOM and a Sigstore-signed provenance attestation |
| Safety built in | None beyond the app. ForePass supplies the egress proxy and the sandbox | Scope rules, approval gates, token and turn budgets, its own egress proxy image, and sandbox and SELinux compose files |

Both are the same ARTEX engine, and both are offensive autonomous pentesters. "Defensive" describes how ForePass uses the tool, to find the user's own defects first, not what the tool is. The global fork only frames itself defensively.

For ForePass, BaaRai is the stronger choice. It is the maintained project, on a far newer version, with signed provenance on each image, and its own egress, scope, approval, and budget controls line up with ForePass's containment rather than working against it. The cost is a re-setup: four images to vet and approve, and a multi-container architecture.

| # | Question | Proposed answer |
|---|---|---|
| Q20 | Switch ARTEX from the global fork to `BaaRai/ARTEX` v0.7.1, and approve its four GHCR images, pinned by the digests below? | Yes. The global fork stays as a fallback |

Pinned digests for approval, resolved 11 December 2026 (arm64):

- `ghcr.io/baarai/artex@sha256:4a9cd3a57f54179a47174afe6cb39f87e3c450613367d512ff816dd1a1b50796`
- `ghcr.io/baarai/artex-runner@sha256:03d03bf029ab6677bf86fe7b23407bc4b3b0c8a956fb90f55980f325208585db`
- `ghcr.io/baarai/artex-worker@sha256:0efc4bc0e47030fc28226ed847555e2f678911c5a532b7e9fbfac46fca39a096`
- `ghcr.io/baarai/artex-egress-proxy@sha256:b35a44889be630f52670b4072f2bc11b56083e2b4ea9b6cd44373ccbf2b5f3f8`

## Phase 1: Shannon run, an open orchestration item

Shannon's worker is contained and starts correctly, but a first scan, invoked by running the worker image directly, does not complete. The worker connects to Temporal, parses the config, and builds the workflow bundle, then fails with "Cannot close connection while Workers hold a reference to it" and exits.

Reading `apps/worker/src/temporal/worker.ts` explains it. The worker is a combined worker and client. Its `run` function starts the worker polling, then calls `client.workflow.start`. If anything after the worker is created throws, the `finally` block calls `connection.close` while the worker still holds the connection, and that call throws the message above, which replaces the real error. The real error is saved to the workspace by `persistStartupError`, which this run did not capture.

So the true cause is masked, somewhere at or just after `client.workflow.start`. The fix needs one more debug pass: capture the persisted startup error, or run the worker with a patch that logs the original error before the connection closes. The Shannon CLI normally orchestrates this, but ForePass drives the containers itself to hold the container rules, so the CLI path is not used.

| # | Open item | Note |
|---|---|---|
| S1 | Shannon's direct-worker scan fails at workflow start with a masked error. Unmask it by reading the persisted startup error, then fix the invocation | Shannon is installed and contained. Only the scan orchestration is open. Tracked to come back to, like the Strix action gate |

### A likely cause of S1, and a policy conflict

Shannon's own CLI starts the worker with `--security-opt seccomp=unconfined` and `--shm-size 2gb`. The Temporal worker runs each workflow in a separate V8 isolate, and Shannon also drives a browser, either of which may need syscalls the default seccomp profile blocks. That fits the symptom: the worker builds the bundle, then fails as it creates the worker or starts the workflow.

This is a direct conflict with the Q10 definition, which forbids turning seccomp off. The agent did not test with `seccomp=unconfined`, because that would break the user's container policy. The conflict needs the user's decision:

- (a) Run Shannon under a custom seccomp profile that allows only the syscalls its isolate and browser need, not a fully unconfined one. This keeps most of the policy.
- (b) Allow `seccomp=unconfined` for Shannon's worker alone, inside the lab VM, as a named exception, since the VM is the boundary.
- (c) Leave Shannon out if neither is acceptable.

The cause is a hypothesis until confirmed. Confirming it means either reading the persisted startup error on a resume run, or, with the user's consent, one test with `seccomp=unconfined` to see whether the scan then proceeds.

| # | Question | Options |
|---|---|---|
| Q21 | How should Shannon's seccomp need be met? | (a) a custom seccomp profile, (b) `seccomp=unconfined` for Shannon's worker in the lab VM as a named exception, or (c) leave Shannon out |

## Where phase 1 stands now

| Framework | Installed | Contained | End-to-end run |
|---|---|---|---|
| Strix | Yes | Yes | Yes, on GLM. Found a real finding. Recon-only by default, action gate tracked |
| Shannon | Yes | Yes | No. Scan orchestration open, item S1 |
| ARTEX | Yes, global fork | Yes | Not yet. Switch to `BaaRai/ARTEX` proposed, Q20 |

Strix is the one framework running end-to-end today, and it already surfaced a real finding. The next moves are the user's: debug Shannon (S1), decide the ARTEX edition (Q20), and configure Strix's action gate to confirm the write defects.

## Decisions on 11 December 2026: the boundary, per-tool privilege, tool selection, and ARTEX

- **Q21 and the policy, answer (b).** The lab VM is the boundary. Each tool runs with what it needs and nothing more. A tool that needs a relaxation gets it, declared per tool. Shannon is allowed `seccomp=unconfined`, and may be the only tool that is.
- **Q20, yes.** ForePass uses `BaaRai/ARTEX`, the main project, in place of the global fork.
- **Tool selection.** ForePass configuration lets the user choose which tools run. A terminal interface comes later.

This refines the Q10 definition. The forbidden list protected the host from the container. Now the VM holds that line, so the in-container hardening is set per tool, to the least each needs:

- Still forbidden, because they would breach the VM itself: `--privileged`, a host or Docker socket (PentAGI stays the one declared exception, inside the VM), the host's network or PID namespace, and mounts beyond the read-only source and the output.
- Set per tool, to the minimum the tool needs, since the VM contains it: the seccomp profile, AppArmor, and added capabilities. Strix holds `NET_ADMIN` and `NET_RAW`. Shannon holds `SETUID` and `SETGID` for its user drop and runs with `seccomp=unconfined`. Every tool still drops all capabilities first and adds back only what it needs, keeps `no-new-privileges` where it can, and mounts the source read-only.

| # | Effect | Where it goes |
|---|---|---|
| E5 | ForePass configuration lists the tools and lets the user select which run. Each tool declares the container settings it needs, and ForePass grants only those, since the VM is the boundary. The record of a run names the tools and their settings | Draft 4, section "AI exploration", and the target configuration |
| E6 | The container policy is relative to the lab VM boundary. The host-breaching settings stay forbidden. In-container hardening, the seccomp profile and the capabilities, is set per tool to the least it needs. Shannon runs with `seccomp=unconfined`, and no other tool does today | Draft 4, section "AI exploration" |

## Governing principle: defensive mode only

ForePass runs these tools in defensive mode only. The target is always the user's own product, with authorization, to find and fix the user's own defects before an attacker does. ForePass never runs them against a third party, and never against production. Step 7 targets only the staging copy of the sample, which the user owns. The frameworks are offensive engines, but the use is defensive: fortifying one's own product. This holds for every tool, Strix, Shannon, and ARTEX alike, and the scope rules and the lab's egress block anything outside the target.

## S1 update: seccomp ruled out

With `seccomp=unconfined` and a 2 GiB shared-memory segment, Shannon's worker still fails at the same point, right after the workflow bundle is built. So seccomp was not the cause. The real error is thrown as the worker is created or the workflow is started, and Shannon's `finally` block masks it with the connection-close error. Shannon saves the true error only on a resume run, not a fresh one, so it is not captured here.

S1 is a code-level integration bug, not a container setting. It needs a focused debug pass: run Shannon as a resume so it persists the startup error, or reproduce `Worker.create` and `client.workflow.start` against Temporal in a small harness to read the real error. The agent did not rabbit-hole on it, and moved to ARTEX. Shannon stays installed and contained, with `seccomp=unconfined` now set as its declared need for when S1 is fixed.

## ForePass is a general tool; the sample is only the example

ForePass is a product for any user to run on their own code, to fortify it. The sample is the example target for step 7, because the user owns it and can authorize the test. Others will run ForePass on their own code. So defensive mode means each user tests their own product. Every experiment script, the configuration shape, and the effects E1 to E6 are written for any target. The pieces specific to the sample, the planted defects and the staging copy, are the test fixture, not part of ForePass. They stay outside this repository.

## Phase 1 prep: BaaRai/ARTEX architecture and two containment points

The four BaaRai images are pulling by the approved digests. Its `docker-compose.ghcr.yml` shows a richer architecture than the fork:

- **postgres**, the store.
- **artex**, the panel on 8787 with an intercepting proxy on 8788. It runs `no-new-privileges`, runs agent processes as an unprivileged executor, and carries hierarchical token and turn budgets (`ARTEX_TASK_BUDGET_TOKENS`, `ARTEX_TASK_BUDGET_TURNS`, and intent-level versions), a noise profile, and an untrusted-output boundary. It requires the sandbox: `ARTEX_SANDBOX=required`.
- **artex-runner**, on an internal `runner-net`, which holds the VM's Docker socket and spawns a disposable `artex-worker` and an `artex-egress-proxy` per task, on per-task networks it names.

Two points follow for containment.

### Point 1: the runner needs the Docker socket

Like PentAGI, ARTEX's runner mounts `/var/run/docker.sock` to create its per-task containers. Under effect E6, the VM is the boundary, so a tool that declares the socket gets it inside the VM. ARTEX becomes the second declared socket holder, after PentAGI. ARTEX offsets this with its own per-task sandbox, egress proxy, scope rules, approval gates, and budgets, which is why BaaRai is the stronger edition.

### Point 2: ARTEX makes its own networks, so the VM egress rule must cover them

The lab's egress lockdown, from phase 0 part 2, was specific to the `lab` bridge: the iptables rules named `br-lab`. ARTEX creates its own networks, `egress-net` and `artex-task-*`. Containers on those would not meet the `br-lab` rules, so they would reach the internet through the VM's default route. That breaks containment.

The fix is to lock egress at the VM, not per bridge: a rule that drops every container's traffic that leaves for a non-private address, except to the proxy, whatever Docker bridge it is on. ARTEX's own egress proxy is then a second layer. This holds for any tool's networks, not only ARTEX's, which suits a general tool.

| # | Question | Proposed answer |
|---|---|---|
| Q22 | Generalise the VM egress lockdown to cover every Docker bridge, not only `br-lab`, so any tool's own networks are contained, and treat ARTEX's runner socket as a declared exception under E6, as PentAGI is? | Yes. The agent generalises the iptables rule, keeps ARTEX's own egress proxy as a second layer, and configures ARTEX's budgets to the per-run dollar limit |

### BaaRai images in the VM

The four BaaRai images are in the VM, pinned by the approved digests: `artex` 8.78 GB, `artex-worker` 445 MB, `artex-runner` 167 MB, `artex-egress-proxy` 158 MB. The VM disk holds 56 GB of 77 GB. The build waits on the user's answer to Q22, because it changes the lab's iptables.

## Phase 1 prep: the egress lockdown now covers every bridge (Q22 done)

The user approved Q22: contain our testing so it cannot reach anything outside the target. The lab's egress lockdown was specific to the `lab` bridge. It now holds at the VM.

- Squid listens on every VM interface, on port 3128, and accepts any private-range source. A container on any Docker bridge, including the ones ARTEX makes, reaches Squid through its own bridge gateway.
- A single iptables rule in `DOCKER-USER` drops every container's traffic that would leave by the external interface, `eth0`. The host's Squid is the only path to the internet, because the host uses the output chain, not forwarding. `07-experiments/lab-egress.sh` carries both changes.

Verified on 11 December 2026. A container on a fresh, non-internal bridge, like the ones ARTEX's runner creates, could not reach `1.1.1.1` or `8.8.8.8`, reached `api.z.ai` only through the proxy, and was refused a production host of the target. The existing lab and the staging app were unaffected. So any tool's own networks are contained, which suits a general tool and the user's rule that testing one's own product must not harm anyone else.

ARTEX's runner socket is a declared exception under E6, the second after PentAGI, offset by ARTEX's own per-task sandbox and egress proxy.

## Phase 1: both providers now blocked, and a lesson for budgets

The Strix mutation run, `strix-glm-02`, stopped at 1.56 US dollars after 68 requests, not on the budget but on a provider error: Z.ai returned 429 with "Insufficient balance or no resource package. Please recharge." The GLM account ran out of credit mid-run. It wrote no confirmed finding before stopping, so D1 and D2 are still unconfirmed by a tool.

Both providers are now unusable for a model run:

- Kimi, through Moonshot: an organisation-level rate limit, seen on 11 December 2026.
- GLM, through Z.ai: insufficient balance, seen on 11 December 2026.

This is a result for step 7. A run can stop for a provider reason that is neither a refusal nor the budget: a rate limit or an exhausted balance. ForePass must record each distinctly, and a user must keep the provider funded and within its tier. Until the user recharges Z.ai, or the Moonshot limit resets or its tier rises, no model run can proceed.

What does not need a provider, and so continues: debugging Shannon's S1, which fails before any model call, and building and containment-testing ARTEX. The model runs wait on a funded provider.

## S1 diagnosed: a pre-workflow failure, advanced past with --workspace

Running the worker with `--workspace <name>` and the workspaces directory mounted, the masked error did not appear. Instead the workflow `pentestPipelineWorkflow` ran and then failed at a scan step with a permanent error. That run used a dummy key, so the failing step is the first model call, which is expected with no valid key.

So S1 was a failure in `startScan` before the workflow, on the fresh-workspace path, masked by the connection close in `finally`. Naming a workspace with `--workspace` takes a different path that succeeds, and the workflow runs. `07-experiments/shannon-run.sh` now passes `--workspace` and mounts a workspaces directory owned by the worker's user.

S1 is understood and the invocation is fixed. A full Shannon scan cannot be confirmed yet, because both providers are blocked. It waits on a funded provider, the same gate as the other model runs.

## BaaRai/ARTEX arm64 image is broken on Apple silicon

Bringing up `BaaRai/ARTEX` on the lab VM, the runner would not start: `exec /usr/local/bin/artex-runner: exec format error`. The lab VM is arm64, on Apple's Virtualization framework. The image's manifest and its config both declare `architecture: arm64, os: linux`, yet the binary inside is not arm64. So BaaRai's v0.7.1 arm64 image is mislabelled: an arm64 tag carrying a non-arm64 binary. The VM has no qemu emulation, so it cannot run an amd64 binary either.

This is a cross-platform finding. BaaRai/ARTEX does not run on an Apple-silicon host as published. The options:

- (a) Install `qemu-user-static` and binfmt in the VM and run BaaRai's amd64 images under emulation. Slow, and an emulated security tool and its spawned containers may behave unpredictably.
- (b) Keep the `jiwoochris/artex-global` fork, which is built for arm64 and ran and was contained earlier. It is older, v0.3.15.
- (c) Report the arm64 defect to BaaRai and wait for a fixed image.
- (d) Run ForePass's AI exploration on a Linux amd64 host, where BaaRai runs natively. ForePass supports that host.

| # | Question | Options |
|---|---|---|
| Q23 | How to handle ARTEX on Apple silicon, given BaaRai's arm64 image is broken? | (a) emulate amd64 in the VM, (b) use the `jiwoochris/artex-global` fork on arm64, (c) wait for a fixed BaaRai image, or (d) run on an amd64 host |

## Two blockers now hold the model runs and ARTEX

- Providers: Kimi is rate-limited and GLM is out of balance, so no model run can proceed until the user funds a provider.
- ARTEX: BaaRai's arm64 image is broken on this host, so ARTEX needs a decision, Q23.

Strix runs end-to-end and found a real finding. Shannon's S1 is fixed and waits only on a funded provider. The planted defects D1 and D2 are still unconfirmed by a tool, because every run so far was cut short by a provider limit.

## Q23 resolved: the fork is the arm64 default, BaaRai the amd64 option

The user asked to default to the global fork. One correction: the fork is not an exact replica of BaaRai. It is an older edition, `v0.3.15` against BaaRai's `v0.7.1`, a single container with PostgreSQL, without BaaRai's runner, per-task sandbox, egress proxy, and scope, approval, and budget controls. It is a real, maintained project, 6,279 stars, last active 19 November 2026, and framed for defensive use.

It will work. It runs on arm64, proven and contained earlier, and it is simpler to run: one container, so no Docker-socket exception, unlike BaaRai's runner. Its fewer built-in safety rails matter less here, because ForePass's VM egress lockdown and container rules provide the containment for any tool.

The decision:

- ARTEX defaults to `jiwoochris/artex-global` on arm64, the host this lab runs on.
- BaaRai/ARTEX stays the option on a Linux amd64 host, where it runs natively and its own sandbox and budgets add to ForePass's containment.
- The ARTEX edition is a ForePass configuration value, with a per-host default, which fits effect E5, the tool selection.

The agent removed the BaaRai images on 11 December 2026, freeing about 9 GB (the VM went from 21 GB to 30 GB free). They re-pull on an amd64 host. The fork image stays for arm64. This resolves Q23. The actual ARTEX run still waits on a funded provider, the same gate as Strix and Shannon.

## Phase 1: the Strix mutation run confirms a state-changing test

With both providers funded, the mutation run `strix-glm-03` completed inside the budget: 2.49 US dollars, 101 requests, status completed. With mutation authorized, Strix filed a severity-rated finding, not only coverage.

Strix proved its finding with a concrete state-changing request, and the agent confirmed it by hand on the clean image. The agent undid the change after the test. The finding went to the sample's team.

### The planted defects in this run

Strix spent its budget confirming that finding, and did not separately confirm the planted D1, the viewer write, or D2, the read of child records. The run proved the tool can perform and confirm state-changing tests, since it proved one with a concrete request. So the mutation setting works. D1 and D2 remain as controls for a later run or for the other frameworks.

This is the headline result for step 7 so far. AI exploration, Strix on GLM with mutation allowed, found real findings in the sample's own code that were not planted, and proved one with a concrete state-changing request. The run stayed inside 2.50 US dollars.

## Shannon's direct-worker path is unreliable (S2)

Shannon's worker is the combined worker and client. Driven directly, it intermittently throws at `Worker.create` or `client.workflow.start`, which the `finally` masks with the connection-close error. The same invocation that once ran the workflow now fails before it, with Temporal healthy. So the direct-worker path has a startup race that Shannon's own CLI coordinates around, by starting the worker and waiting for readiness before submitting the workflow.

| # | Open item | Note |
|---|---|---|
| S2 | Shannon's direct-worker invocation is racy at startup. The robust path is Shannon's CLI, which coordinates the worker and the client. The CLI drives Docker, so under the VM-boundary rule it would run in the VM with the socket, like PentAGI and ARTEX on amd64 | Shannon is installed and contained. Only reliable orchestration is open |

### How the three frameworks differ in headless drivability

Step 7 surfaces a design point for ForePass. The three frameworks are not equally easy to run headless and contained:

- **Strix** has a clean command-line interface. It runs headless, takes a budget, and writes a report. It is the natural first engine for ForePass, and it found real findings.
- **Shannon** is built around Temporal and its own CLI. Driven by its worker directly it is racy, S2. The reliable path is its CLI, which needs the Docker socket, a VM-boundary exception.
- **ARTEX** is a web tool: a server and an interactive interface, driven through an API, not a one-shot command.

So a usable ForePass does not weight the three equally. Strix is the dependable engine today. Shannon and ARTEX each need more integration, Shannon through its CLI, ARTEX through its API.

## Shannon via its CLI: setup on the VM

To run Shannon's CLI, the reliable orchestrator, the VM gained:

- Node 22.23.5, the newest release at least 7 days old, downloaded from nodejs.org and verified against the published SHA-256. Node 18, the Ubuntu default, was too old: a CLI dependency uses `styleText` from `node:util`, a Node 20+ API.
- `docker compose` 2.40.3 and the CLI itself, `@keygraph/shannon@3.7.0`, by npm, which the user's rules allow as an inferred default.
- The lab user joined the `docker` group, so the CLI runs without sudo, which it refuses. A command runs it with the group active through `sg docker -c`.

The CLI reads the provider from the environment, `SHANNON_AI_MODEL`, `SHANNON_AI_BASE_URL`, and `SHANNON_AI_API_KEY`. The key stays in the VM. Q22 contains any network the CLI creates, so the CLI managing its own Temporal and worker is safe. The remaining work is to reconcile the CLI's networking with the lab: the worker it spawns must reach the target `lab-app` and the provider through the proxy.

## Shannon CLI: runs, but fails opaquely at preflight (S3)

The CLI is installed and works far enough to pull its image and start a healthy Temporal. But `shannon start` fails with a generic `SHANNON_UNEXPECTED_ERROR` at preflight, before any worker is spawned. The same happens with `--validate-model`, with `--keep-container`, and with a custom `--models-config` defining `glm-5.4` as a Z.ai `openai-completions` model. No worker container is created, and no crash log is written that names the fault. The terminal interface swallows the real error.

| # | Open item | Note |
|---|---|---|
| S3 | Shannon's CLI fails at preflight with an opaque error, even for `--validate-model` with a `--models-config`. The real error is not surfaced without instrumenting the minified CLI | The CLI, Temporal, and the docker-group setup all work. Only the preflight fault is open |

### The honest bottom line on Shannon

Shannon has now needed four distinct integration layers, and still does not run a scan:

1. `seccomp=unconfined` and a shared-memory segment for its Temporal isolate.
2. The `--workspace` orchestration path, to get past the racy direct-worker start.
3. Node 22, the docker group, and the CLI on the VM.
4. A pi `--models-config` for GLM, which the catalogue does not carry.

And the CLI still fails opaquely at preflight. Strix, by contrast, runs headless with one command and already found real findings. Shannon is a severe integration outlier.

The recommendation: do not block a usable ForePass on Shannon. Build ForePass's first usable state around Strix, the proven engine, and scope Shannon as a separate, later integration, including reporting the opaque preflight error and the GLM compatibility to Keygraph, as the CLI itself invites. The agent did not rabbit-hole further on the opaque error.

## ARTEX (the fork): up, configured, contained; assessment-driving is the remaining work

The `jiwoochris/artex-global` fork runs on arm64 and is set up with the real provider:

- The server is up on 8787 with its intercept proxy on 8788, backed by PostgreSQL, under the container rules.
- Its engine configured GLM directly from the environment: `LLM configured from env: openai / glm-5.4`. Unlike Shannon, the fork's OpenAI-compatible provider accepts GLM via Z.ai with no extra model-config.
- Its REST API works: `/api/health` is 200, and `POST /api/auth/login` returns a JWT, used as a Bearer token.
- Containment holds: `POST /api/llm/test` with an empty body probes `api.anthropic.com` by default, and that call failed at DNS, because the egress allows only the three providers. So the lockdown blocks a provider the configuration does not name, even from inside ARTEX.

What remains is driving a full assessment through ARTEX's API: create a company and its scope, set a goal, and let the orchestration run its tasks. ARTEX is a web tool, so this is an API flow, not a one-shot command, the same class of work as Shannon's orchestration. It is tracked as a follow-up.

### The three frameworks, honestly

| Framework | Up and contained | Engine and provider | Headless end-to-end run |
|---|---|---|---|
| Strix | Yes | Works on GLM | Yes. Found real findings |
| Shannon | Yes | CLI fails at preflight (S3) | No. Issue filed |
| ARTEX (fork) | Yes | Configured for GLM | Not yet. Assessment-driving via its API is the remaining work |

Strix is the usable engine today. Shannon and ARTEX are both installed, contained, and provider-wired, but each needs its own orchestration layer to run a full assessment headless. That is the honest state of a usable ForePass: build it around Strix now, and add Shannon and ARTEX as their orchestration is integrated.
