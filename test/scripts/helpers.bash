# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d3dbf0dc-0727-4c14-ba52-5fd8f2977018
# Created: 2026

# COMPONENT: root script test helpers
# PURPOSE: Give each BATS test a scratch repository and fake tools, so a test
#          never changes the real repository and never uses the network.

REPO_ROOT="$(cd -- "${BATS_TEST_DIRNAME}/../.." && pwd)"

# Copies one root script into a fresh scratch repository. Sets SCRATCH.
copy_script()
{
    SCRATCH="${BATS_TEST_TMPDIR}/repo"
    mkdir -p "${SCRATCH}"
    cp "${REPO_ROOT}/$1" "${SCRATCH}/$1"
    chmod +x "${SCRATCH}/$1"
}

# Writes a fake Python interpreter. It answers the version check with
# FAKE_OLD_PYTHON, creates a virtual environment that holds a copy of itself,
# and records every other call in FAKE_LOG with the status FAKE_STATUS.
make_fake_python()
{
    FAKE_PYTHON="${BATS_TEST_TMPDIR}/fake-python"
    export FAKE_LOG="${BATS_TEST_TMPDIR}/calls.log"
    cat > "${FAKE_PYTHON}" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "-c" ]]; then
    exit "${FAKE_OLD_PYTHON:-0}"
fi
if [[ "$1" == "-m" && "$2" == "venv" ]]; then
    mkdir -p "$3/bin"
    cp "$0" "$3/bin/python"
    exit 0
fi
if [[ "$*" == "-m pip install --help" ]]; then
    # A pip of 26.1 or later names the age check. FAKE_OLD_PIP stands for an older pip, which the pinned pip of
    # pip.txt replaces, unless FAKE_PIP_STAYS_OLD says that the install changed nothing.
    if [[ -z "${FAKE_OLD_PIP:-}" ]] || { [[ -z "${FAKE_PIP_STAYS_OLD:-}" ]] && grep -q 'pip.txt' "${FAKE_LOG}" 2>/dev/null; }; then
        printf '  --uploaded-prior-to <datetime>\n'
    fi
    exit 0
fi
printf '%s\n' "$*" >> "${FAKE_LOG}"
exit "${FAKE_STATUS:-0}"
EOF
    chmod +x "${FAKE_PYTHON}"
}

# Copies containers/build_context.py and containers/test/ into the scratch
# repository, and writes a fake runtime there. The fake answers the label query
# of image inspect with the given label, and records every other call in
# FAKE_LOG with the status 0.
make_fake_runtime()
{
    export FAKE_LOG="${BATS_TEST_TMPDIR}/calls.log"
    mkdir -p "${SCRATCH}/containers"
    cp "${REPO_ROOT}/containers/build_context.py" "${SCRATCH}/containers/"
    cp -R "${REPO_ROOT}/containers/test" "${SCRATCH}/containers/"
    printf '#!/usr/bin/env bash\nif [[ "$*" == *org.forepass.build-context* ]]; then printf "%%s\\n" "%s"; exit 0; fi\nprintf "%%s\\n" "fake-runtime $*" >> "${FAKE_LOG}"\nexit 0\n' "$1" > "${SCRATCH}/fake-runtime"
    chmod +x "${SCRATCH}/fake-runtime"
}

# Writes an executable at a path in the scratch repository. It records its
# arguments in FAKE_LOG and exits with the given status.
make_fake_command()
{
    export FAKE_LOG="${BATS_TEST_TMPDIR}/calls.log"
    mkdir -p "$(dirname -- "${SCRATCH}/$1")"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "%s $*" >> "${FAKE_LOG}"\nexit %s\n' "$1" "$2" > "${SCRATCH}/$1"
    chmod +x "${SCRATCH}/$1"
}
