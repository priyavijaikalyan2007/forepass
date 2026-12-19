<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 5c2ae820-fbd1-410f-aa0f-8494a3d239ac
Created: 2026
-->

<!-- AGENT: User documentation for the Cloud Run service file check. -->

# Cloud Run service files

A Cloud Run service file is the YAML that `gcloud run services replace` reads.
It is a Knative `Service`. A Kubernetes scanner reads it as a pod, but Cloud
Run accepts only some Kubernetes fields, so those results do not describe Cloud
Run. The ForePass Cloud Run check reads the fields of
[Google's reference for the service file](https://cloud.google.com/run/docs/reference/yaml/v1)
instead, inside ForePass. It runs no tool and no container.

| Rule | What it finds | Level | Category |
|---|---|---|---|
| `cloud-run.plain-secret` | A variable whose name says it holds a secret, given as a plain `value` | Error | 1, row T01-07 |
| `cloud-run.image-not-pinned` | An image named by tag, not by digest | Warning | 2, row T02-04 |
| `cloud-run.public-without-invoker-check` | Ingress from the internet with the invoker IAM check off and no IAP | Note | 13, row T13-15 |
| `cloud-run.default-service-account` | No `serviceAccountName`, or the Compute Engine default service account | Warning | 14, row T14-08 |
| `cloud-run.bootstrap-admin` | A Keycloak bootstrap admin in the environment | Warning | 15, row T15-08 |
| `cloud-run.keycloak-start-dev` | Keycloak started with `start-dev` | Error | 15, row T15-09 |
| `cloud-run.keycloak-hostname-not-strict` | Keycloak's `hostname-strict` set to false with no hostname | Warning | 15, row T15-09 |
| `cloud-run.keycloak-debug-log` | A Keycloak root log level of `debug`, `trace`, or `all` | Warning | 15, row T15-09 |
| `cloud-run.single-instance` | At most one instance, so no other instance takes over | Note | 16, row T16-08 |

A service file can hold a password, so a finding names the variable and the
line, never a value.

## Which files

The check reads each `.yaml` and `.yml` file that holds a document with
`apiVersion: serving.knative.dev/v1` and `kind: Service`. It reads every
document of a file that has several. It leaves out the folders it always leaves
out, such as `node_modules`, and the paths of the
[scan scope](configuration.md#the-scan-scope).

A file from `gcloud run services describe` also holds server fields, such as
`status`, `uid`, and `resourceVersion`. The check reads none of them, so an
exported file and a written one give the same findings.

A file that does not parse, such as a template with `{{ }}` marks, is left out.
The runner's note in `summary.md` counts each such file.

A Knative service that runs outside Cloud Run gets the same checks. The
finding for a missing service account says what Cloud Run and Knative each do.

## Secrets

Cloud Run gives a secret from Secret Manager through `valueFrom.secretKeyRef`:

```yaml
env:
- name: KC_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: db-password
      key: latest
```

A plain `value` sits in the service's settings, where anyone who can read the
service can see it. The check reports a plain value when the last word of the
variable's name is a secret word:

- `PASSWORD`, `PASSWD`, `PWD`, `SECRET`, `TOKEN`, `CREDENTIAL`, `CREDENTIALS`,
  `PASSPHRASE`, or `APIKEY`
- `KEY` after `API`, `PRIVATE`, `ACCESS`, `SECRET`, `SIGNING`, `ENCRYPTION`,
  `HMAC`, or `MASTER`

So `KC_DB_PASSWORD` and `STRIPE_API_KEY` count, and `TOKEN_LIFESPAN` and
`SECRET_NAME` do not. An empty value is not reported. The secret scanners
still read each value, whatever its name.

## Who can call the service

Ingress decides where requests can come from. Google's reference gives three
values for `run.googleapis.com/ingress`: `all`, `internal`, and
`internal-and-cloud-load-balancing`. Without the annotation, the service takes
requests from the internet.

The invoker IAM check decides who can call it. The annotation
`run.googleapis.com/invoker-iam-disabled: 'true'` turns the check off. With
ingress `all` and the check off, anyone on the internet can call the service.
The check reports a note, because a public site or an identity provider is
public by design.

With `run.googleapis.com/iap-enabled: 'true'`, the check reports nothing.
Google's page on IAP for Cloud Run says that IAP secures every ingress path,
the `run.app` address among them. Cloud Run applies IAP before its IAM check.

## Service account

Without `serviceAccountName`, Cloud Run runs the service as the Compute Engine
default service account, `PROJECT_NUMBER-compute@developer.gserviceaccount.com`.
Google advises against it. Give each service its own account with only the
roles it needs.

## Instances

A maximum can be set for the service or for its revisions:

| Level | Annotation | Where |
|---|---|---|
| Service | `run.googleapis.com/maxScale` | `metadata.annotations` |
| Revision | `autoscaling.knative.dev/maxScale` | `spec.template.metadata.annotations` |

Each maximum caps the service, so the check takes the lower one. With manual
scaling, `run.googleapis.com/scalingMode: manual`, it reads
`run.googleapis.com/manualInstanceCount`. A count of 0 stops the service on
purpose, so the check does not report it.

## Keycloak settings

The Keycloak rules apply to a container that runs Keycloak. Such a container
has `keycloak` in its image name, `kc.sh` in its command, or a variable that
starts with `KC_` or `KCRAW_`. It reads each option from its
variables, such as `KC_HOSTNAME_STRICT` and `KCRAW_HOSTNAME_STRICT`, and from
its argument, such as `--hostname-strict`. An argument wins over a variable, as
Keycloak's configuration guide says.

| Rule | Keycloak 26.8.3 behavior |
|---|---|
| `cloud-run.bootstrap-admin` | Keycloak reads `KC_BOOTSTRAP_ADMIN_USERNAME`, `KC_BOOTSTRAP_ADMIN_PASSWORD`, `KC_BOOTSTRAP_ADMIN_CLIENT_ID`, and `KC_BOOTSTRAP_ADMIN_CLIENT_SECRET`, or their `KCRAW_` forms. It still reads the older `KEYCLOAK_ADMIN` and `KEYCLOAK_ADMIN_PASSWORD`. It uses them only when it creates the master realm |
| `cloud-run.keycloak-start-dev` | The help of `start-dev` says not to use it when deploying to production |
| `cloud-run.keycloak-hostname-not-strict` | With `hostname-strict` false and no `hostname`, Keycloak takes its address from each request's headers. With a hostname set, Keycloak ignores `hostname-strict`, so the check does too |
| `cloud-run.keycloak-debug-log` | `log-level` is a list, such as `info,org.keycloak.events:debug`. An entry without a `:` sets the root level, and the first entry for a category wins. The default root level is `info`. The check reads the root level only, because a debug level for one category is a deliberate choice |

The bootstrap admin finding names each bootstrap variable of the container in
one finding. A bootstrap password given as a plain value is also a
`cloud-run.plain-secret` error.

## Where each finding lands

| Rule | Line |
|---|---|
| `cloud-run.plain-secret` | The `value` of the variable |
| `cloud-run.image-not-pinned` | The `image` |
| `cloud-run.public-without-invoker-check` | The `run.googleapis.com/invoker-iam-disabled` annotation |
| `cloud-run.default-service-account` | The `serviceAccountName`. Without one, the first key of the template's `spec` |
| `cloud-run.bootstrap-admin` | The first bootstrap variable of the container |
| `cloud-run.single-instance` | The lower `maxScale`, or the service-level one when both are equal. With manual scaling, `run.googleapis.com/manualInstanceCount` |
| `cloud-run.keycloak-start-dev` | The `start-dev` argument |
| `cloud-run.keycloak-hostname-not-strict` | The variable or argument that sets `hostname-strict` |
| `cloud-run.keycloak-debug-log` | The variable or argument that sets `log-level` |

## Comments

Put a [ForePass comment](configuration.md#the-forepass-comment) at the end of
the line where the finding lands, or on the line above. When
`gcloud run services describe` writes both limits as 1, the finding lands on
the service-level one:

```yaml
metadata:
  annotations:
    # forepass:ignore cloud-run.single-instance -- the job must not run twice
    run.googleapis.com/maxScale: '1'
```

## What it does not check

- The deployed service and its IAM bindings, such as `allUsers` holding the
  invoker role. They belong to the cloud track.
- A service file in JSON.
- A Cloud Run job or worker pool.
- The other fields that Kubernetes scanners check, such as a seccomp profile.
  Cloud Run runs each container in its own sandbox and accepts only some
  Kubernetes fields. No field has been checked against Google's reference yet.

## Run it

```bash
forepass code <FOLDER>
```
