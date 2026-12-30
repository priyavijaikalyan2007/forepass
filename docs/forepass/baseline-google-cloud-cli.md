<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 17fedc77-60e4-49c8-83a3-636aff7e4ee5
Created: 2026
-->

<!-- AGENT: User documentation for reading a baseline from a GCS bucket with the Google Cloud command-line tool. -->

# A baseline in a GCS bucket

A job that keeps its baseline in a private Google Cloud Storage bucket names it
with `gs://<bucket>/<path>`. ForePass reads it with the Google Cloud
command-line tool, in Google's own slim image, pinned by its digest in
`tools.lock`. ForePass never writes to the bucket.

## What you need

- Docker or Podman, the same requirement as the other runners.
- The Google image. A scan never pulls an image, so pull it once yourself:

```bash
docker pull gcr.io/google.com/cloudsdktool/google-cloud-cli@sha256:9ed9e7ffcc8e6530b02a7573bdeb7b089933247d4cd69115ed983bce21b8ce77
```

- The grant `baseline = "gcs"` in the target's `forepass.toml`:

```toml
baseline_store = "gs://example-forepass/runs/latest"

[network]
baseline = "gcs"
```

- Credentials that may read the bucket: `storage.objects.get` on the files,
  and `storage.objects.list` on the bucket. Then GCS tells a missing optional
  file from a refused one.

A path in the bucket may not hold `*`, `?`, `[`, `]`, or `#`. The Google tool
reads the first four as wildcards.

## Where the credentials come from

ForePass passes the Google tool your credentials in two ways, as you decided on
30 December 2026:

- Your folder `~/.config/gcloud`, when it exists, mounted read-only. The
  container copies it into its own memory, with no log files, since the tool
  writes there. So your files never change.
- The key file that `GOOGLE_APPLICATION_CREDENTIALS` names in ForePass's own
  environment, mounted read-only. The tool signs in with it, in the container
  only. A CI job usually sets this variable. A service account key works. A
  configuration of workload identity federation that reads a file of the host
  does not, since the container sees only the key file itself.

The target's `forepass.toml` never names a credential or a path to one.

The target's `forepass.toml` does name the bucket and grant it. So a target
that you did not write can make ForePass read its bucket with your
credentials. The bucket's owner can then see in its logs which Google identity
read it. Check the bucket and the grant of a target before you scan it.

## What it reads

A path that ends with `.sarif` names one findings file. Any other path names a
run folder, and ForePass reads its `findings.sarif`, `unchecked.sarif`, and
`run.json`. Only `findings.sarif` must be there.

The tool first reads each file's size, so a file over 512 MiB stops the run
before any of it arrives. Each file then passes the same checks as a local
baseline. The tool reaches Google through the container runtime's own network,
so the grant covers more than one host. The tool's error text stays in the
container, and the error names only what went wrong:

| Error | What to do |
|---|---|
| The bucket holds no such file | Check the bucket and the path |
| GCS refused the read | Grant `storage.objects.get` and `storage.objects.list` |
| The Google Cloud tool found no credentials | Set `GOOGLE_APPLICATION_CREDENTIALS`, or sign in with `gcloud auth login` |
| The file is larger than 512 MiB | Name a smaller findings file |

`forepass tools check` watches the image on gcr.io. Google publishes no source
repository that tags each release of the tool. So each advisory source, OSV,
the GitHub Advisory Database, the repository, and NVD, lists the image as a
part that it does not cover.
