# Upstream bug report for KeygraphHQ/shannon (ready to file)

Title: shannon start exits with SHANNON_UNEXPECTED_ERROR at preflight; real error not surfaced

---

## Summary

`shannon start` exits immediately with `ERROR: Shannon encountered an unexpected
failure. Reference code: SHANNON_UNEXPECTED_ERROR`, right after the banner and
before any worker container is created. The underlying error is never surfaced
(the terminal interface replaces it with the generic code), and there is no
crash log that names the fault, so there is no way to tell what actually failed.

## Environment

- `@keygraph/shannon@3.7.0`, installed globally via npm
- Node v22.23.5, linux/arm64 (Ubuntu 24.04 in a VM)
- Docker and `docker compose` v2, self-hosted, run as a non-root user in the `docker` group
- Provider: GLM 5.4 via Z.ai, OpenAI-compatible, supplied through `--models-config`

## Steps and what happens

1. `shannon start -u <url> -r <repo> ...` pulls `keygraph/shannon:3.7.0` and starts Temporal, which becomes healthy.
2. Immediately after the banner it exits with `SHANNON_UNEXPECTED_ERROR`. No worker container is created (verified with `--keep-container`).
3. The same happens with `--validate-model`, and with `--validate-model --models-config models.json`, where `models.json` defines a Z.ai `openai-completions` provider carrying `glm-5.4` and `SHANNON_AI_MODEL=zai:glm-5.4`.
4. Nothing under `~/.shannon` or the workspace names the fault. The workspace `launch.json` holds only `{"schema_version":1,"model_only":true}`.

## Expected

The real preflight error surfaced (or, for a `--models-config` fault, the
offending field, as the docs describe), or a documented way to retrieve it.

## Questions

- Is there a debug or verbose environment variable that prints the underlying stack instead of the generic reference code?
- Where, if anywhere, does the CLI persist the unexpected-error stack trace?
- Any known issue with a custom `--models-config` for an OpenAI-compatible gateway, such as GLM via Z.ai, failing at preflight?

Happy to provide more detail or test a patch.

---

To file this yourself:

    gh issue create --repo KeygraphHQ/shannon \
      --title "shannon start exits with SHANNON_UNEXPECTED_ERROR at preflight; real error not surfaced" \
      --body-file specs/research/07-experiments/shannon-upstream-issue.md
