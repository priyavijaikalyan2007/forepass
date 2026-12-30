<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: 62901fe0-15f4-4d49-b437-5cff1a9b7c80
Created: 2026
-->

<!-- AGENT: User documentation for reading a baseline from an S3 bucket with the AWS command-line tool. -->

# A baseline in an S3 bucket

A job that keeps its baseline in a private S3 bucket names it with
`s3://<bucket>/<path>`. ForePass reads it with the AWS command-line tool, in
AWS's own image, pinned by its digest in `tools.lock`. ForePass never writes to
the bucket.

## What you need

- Docker or Podman, the same requirement as the other runners.
- The AWS image. A scan never pulls an image, so pull it once yourself:

```bash
docker pull amazon/aws-cli@sha256:fb403a66a6ff9d8b166a20c18e6904b04aa25fcf8f27ce748752dcffece394f7
```

- The grant `baseline = "s3"` in the target's `forepass.toml`:

```toml
baseline_store = "s3://example-forepass/runs/latest"

[network]
baseline = "s3"
```

- Credentials that may read the bucket: `s3:GetObject` on the files, and
  `s3:ListBucket` on the bucket. Without `s3:ListBucket`, S3 answers a missing
  file with "access denied". Then ForePass cannot tell a missing optional file
  from a refused one, so it stops the run.

## Where the credentials come from

ForePass passes the AWS tool your credentials in two ways, as you decided on
30 December 2026:

- Your folder `~/.aws`, when it exists, mounted read-only. The container copies
  it into its own memory, since the tool writes caches there. So your files
  never change.
- These variables of ForePass's own environment, by name and never by value:
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
  `AWS_PROFILE`, and `AWS_REGION`. A CI job usually sets these.

The target's `forepass.toml` never names a credential or a path to one.

The target's `forepass.toml` does name the bucket and grant it. So a target
that you did not write can make ForePass read its bucket with your
credentials. The bucket's owner can then see in its logs which AWS identity
read it. Check the bucket and the grant of a target before you scan it.

## What it reads

A path that ends with `.sarif` names one findings file. Any other path names a
run folder, and ForePass reads its `findings.sarif`, `unchecked.sarif`, and
`run.json`. Only `findings.sarif` must be there.

The tool first reads each file's size, so a file over 512 MiB stops the run
before any of it arrives. Each file then passes the same checks as a local
baseline. The tool reaches AWS through the container runtime's own network, so
the grant covers more than one host. The tool's error text stays in the
container, and the error names only what went wrong:

| Error | What to do |
|---|---|
| The bucket holds no such file | Check the bucket and the path |
| S3 refused the read | Grant `s3:GetObject` and `s3:ListBucket` |
| The AWS tool found no credentials | Set the variables, or sign in so that `~/.aws` holds credentials |
| The file is larger than 512 MiB | Name a smaller findings file |
