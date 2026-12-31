# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 2f0cae5d-40cf-463b-810a-ff4a2c3d4e27
# Created: 2026

# A self-built image for the .NET code-security runner. There is no official
# ForePass image, so a user builds this one. The base image is pinned by digest,
# and the two analyzer packages are pinned by exact version in analyzers.props.
# The base digest is a .NET 10 SDK build older than the seven-day age window, to
# match ForePass's own supply-chain caution.

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:212fe4cb74627d5adf9817a4088906ae3edff1bd853bb27565d4b46731efe61e

ENV DOTNET_NOLOGO=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1

# The ForePass analyzer injection. scan.rsp holds the MSBuild switches of each
# restore and build, and it imports analyzers.props before the project body and
# analyzers.targets after it.
COPY analyzers.props /forepass/analyzers.props
COPY analyzers.targets /forepass/analyzers.targets
COPY scan.rsp /forepass/scan.rsp
COPY forepass.globalconfig /forepass/forepass.globalconfig
# The source of the tool that lists each rule's default severity (#540). The
# image keeps only the table it writes.
COPY descriptors /tmp/descriptors

# Build a stub project through the exact injection path ForePass uses at scan
# time. This does four things. It pins and caches the analyzer packages into a
# read-only fallback folder, so the analyzer assets are available offline during
# a scan. It proves the packages restore on this SDK. It fails the image build
# if any analyzer, such as the 2022-era Security Code Scan, cannot load on this
# SDK's Roslyn, which the compiler reports as a CS803x warning. And the stub
# holds planted leaks, so the build fails unless each dispose rule that
# forepass.globalconfig turns on by ID actually fires. The leaks use FileStream
# and StreamReader, because the dispose analysis exempts MemoryStream. A
# Web.config disables request validation, so the build fails unless Security
# Code Scan reads it as an additional file (#538). The stub also lists the
# analyzer assemblies that its compile loaded, and the descriptor tool writes
# the default severity of each of their rules to /forepass/rule-defaults.tsv.
# The compiler's SARIF log writes a Hidden rule as "note", the same as an Info
# rule, and the build never reports a Hidden rule, so the corpus inventory
# reads this table (#540). The stub sits under /work/src, as a target's copy
# does, so the build fails unless its log is where analyzers.targets puts it
# (#542). The image keeps the stub's log as /forepass/baseline.sarif. The runner
# compares each project's log with it, to find the rules that a target's
# configuration hides (#541).
RUN set -eux; \
    stub=/work/src/ForePassStub; \
    mkdir -p /work/out /forepass/fallback "${stub}"; \
    dotnet new classlib -o "${stub}" -n ForePassStub; \
    printf '%s\n' \
        'namespace ForePassStub;' \
        'public class Holder' \
        '{' \
        '    private readonly System.IO.FileStream _file = new System.IO.FileStream("a", System.IO.FileMode.Open);' \
        '    public long Size() => _file.Length;' \
        '}' \
        'public sealed class Owner : System.IDisposable' \
        '{' \
        '    private readonly System.IO.FileStream _file = new System.IO.FileStream("b", System.IO.FileMode.Open);' \
        '    public long Size() => _file.Length;' \
        '    public void Dispose() { }' \
        '}' \
        'public class Reader' \
        '{' \
        '    public string First(string path)' \
        '    {' \
        '        var reader = new System.IO.StreamReader(path);' \
        '        return reader.ReadLine() ?? string.Empty;' \
        '    }' \
        '}' > "${stub}/Leak.cs"; \
    printf '%s\n' \
        '<configuration>' \
        '  <system.web>' \
        '    <pages validateRequest="false" />' \
        '  </system.web>' \
        '</configuration>' > "${stub}/Web.config"; \
    printf '%s\n' \
        '<Project>' \
        '  <Target Name="ForePassListAnalyzers" AfterTargets="CoreCompile">' \
        '    <WriteLinesToFile File="/tmp/analyzers.txt" Lines="@(Analyzer)" Overwrite="true" />' \
        '  </Target>' \
        '</Project>' > "${stub}/Directory.Build.targets"; \
    if ! HOME=/tmp NUGET_PACKAGES=/forepass/fallback \
        dotnet build "${stub}/ForePassStub.csproj" -c Release -noAutoResponse @/forepass/scan.rsp \
        > /tmp/stub-build.log 2>&1; then \
        cat /tmp/stub-build.log; echo 'The analyzer stub build failed.' >&2; exit 1; \
    fi; \
    cat /tmp/stub-build.log; \
    if grep -Eq 'warning CS803[0-9]' /tmp/stub-build.log; then \
        echo 'An analyzer could not load on this SDK (CS803x). The pin needs review.' >&2; \
        exit 1; \
    fi; \
    for rule in CA1001 CA2000 CA2213 SCS0021; do \
        if ! grep -Eq "warning ${rule}" /tmp/stub-build.log; then \
            echo "${rule} did not fire on its planted case." \
                "analyzers.props or forepass.globalconfig is not applied." >&2; \
            exit 1; \
        fi; \
    done; \
    log=/work/out/ForePassStub/ForePassStub.csproj/net10.0.sarif; \
    if [ ! -f "${log}" ]; then \
        echo "The stub wrote no log at ${log}. analyzers.targets is not applied." >&2; \
        exit 1; \
    fi; \
    cp "${log}" /forepass/baseline.sarif; \
    HOME=/tmp dotnet build /tmp/descriptors/Descriptors.csproj -o /tmp/descriptors-bin; \
    HOME=/tmp dotnet /tmp/descriptors-bin/Descriptors.dll /tmp/analyzers.txt "${log}" \
        > /forepass/rule-defaults.tsv; \
    for rule in CA5351 SCS0005 RCS1001 RCS1005; do \
        if ! awk -F '\t' -v rule="${rule}" '$1 == rule { found = 1 } END { exit !found }' \
            /forepass/rule-defaults.tsv; then \
            echo "${rule} has no row in rule-defaults.tsv. The analyzer list is incomplete." >&2; \
            exit 1; \
        fi; \
    done; \
    # The image keeps nothing from the builds in /tmp, such as NuGet's scratch folder.
    find /tmp -mindepth 1 -delete; \
    rm -rf /work; \
    chmod -R a+rX /forepass

# Run as a non-root user. ForePass also sets the user at run time, which
# overrides this, but a fixed non-root user is the safe default.
USER 1000:1000

ENTRYPOINT ["dotnet"]
