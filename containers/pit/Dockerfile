# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: d6ae80fc-068b-4ef1-9110-a27fcb1d1f4c
# Created: 2026

# A self-built image for PIT 1.31.0, the mutation tester for Java, with its JUnit 5 plugin 1.2.3 (#460). PIT has no
# official image. The base is the Temurin 21 image that the user approved, pinned by digest. PIT starts each test
# worker with this image's java.
#
# The jars are the classpath of pitest-command-line 1.31.0 and pitest-junit5-plugin 1.2.3, as Maven resolves it,
# without the HTML report and its two template jars. ForePass asks PIT for XML only, and a run without them wrote the
# XML report. The JUnit 5 plugin sits in /opt/pit/junit5, apart from the others, since a module whose tests use JUnit 4
# alone fails with it on the classpath. ForePass adds it for a module whose tests use the JUnit Platform, as a
# pitest-maven user adds it to the plugin's dependencies. Each jar comes from Maven Central. The build checks its
# SHA-256, and its PGP signature against the key checked in beside this file. Each key's tie to its project:
#
# - PIT, pitest, pitest-entry, pitest-command-line, and pitest-junit5-plugin, by Henry Coles's key,
#   18CD85CBC5C1DB1684C5E59FA8E3B39F19E1CCE7. Henry Coles is the one developer of pitest-parent's POM. The key also
#   signs pitest 1.20.0 of 2025.
# - ASM 9.11.1, asm, asm-analysis, asm-commons, asm-tree, and asm-util, by Eric Bruneton's key,
#   A5BD02B93E7A40482EB1D66A5F69AD087600B22C. The key's name and address match the creator in ASM's POM.
# - Apache Commons Lang 3.18.0 and Text 1.14.0, by Gary David Gregory's key,
#   2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB. The KEYS file of Apache Commons lists it.
# - jopt-simple 4.9, by Paul Holser's key, 517B94F8D0A46317A28D8AB30DA8A5EC02D11EAD. The key's name and address
#   match the developer in jopt-simple's POM.

FROM eclipse-temurin:21-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630

ARG PITEST_VERSION=1.31.0
ARG JUNIT5_PLUGIN_VERSION=1.2.3
ARG ASM_VERSION=9.11.1
ARG PITEST_SIGNER=18CD85CBC5C1DB1684C5E59FA8E3B39F19E1CCE7
ARG ASM_SIGNER=A5BD02B93E7A40482EB1D66A5F69AD087600B22C
ARG COMMONS_SIGNER=2DB4F1EF0FA761ECC4EA935C86FDC7E2A11262CB
ARG JOPT_SIGNER=517B94F8D0A46317A28D8AB30DA8A5EC02D11EAD

COPY pitest-release-key.asc asm-release-key.asc commons-release-key.asc jopt-simple-release-key.asc /tmp/keys/

RUN set -eu; \
    central="https://repo1.maven.org/maven2"; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/keys/*.asc; \
    mkdir -p /opt/pit/lib /opt/pit/junit5; \
    fetch() { \
        path="$1"; sha="$2"; signer="$3"; file="$(basename "${path}")"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}" "${central}/${path}"; \
        curl -fsSL --proto '=https' -o "/tmp/${file}.asc" "${central}/${path}.asc"; \
        echo "${sha}  /tmp/${file}" | sha256sum -c -; \
        gpg --batch --status-fd 1 --verify "/tmp/${file}.asc" "/tmp/${file}" > "/tmp/${file}.status"; \
        grep -q "^\[GNUPG:\] VALIDSIG ${signer} .* ${signer}$" "/tmp/${file}.status"; \
        mv "/tmp/${file}" "${4:-/opt/pit/lib}/"; \
    }; \
    p="org/pitest"; v="${PITEST_VERSION}"; \
    fetch "${p}/pitest/${v}/pitest-${v}.jar" \
        7b320958c19b31896f618d4b6f59ef27b5820ef9146a1f5d1ccedd7ce4b078de "${PITEST_SIGNER}"; \
    fetch "${p}/pitest-entry/${v}/pitest-entry-${v}.jar" \
        2bdce9ee90abcdac53f330b6c834bd75e58385b9317c6b9d7305860c8693f0a5 "${PITEST_SIGNER}"; \
    fetch "${p}/pitest-command-line/${v}/pitest-command-line-${v}.jar" \
        27604ecec89bdc162137ca6e0403e3955edf707763cee23c1de81c6897a2bfb3 "${PITEST_SIGNER}"; \
    fetch "${p}/pitest-junit5-plugin/${JUNIT5_PLUGIN_VERSION}/pitest-junit5-plugin-${JUNIT5_PLUGIN_VERSION}.jar" \
        d3e2fcc8db5fd52c0c4ac2fe0d937e64da3df39b657093a1581b5fd463f9be64 "${PITEST_SIGNER}" /opt/pit/junit5; \
    a="org/ow2/asm"; w="${ASM_VERSION}"; \
    fetch "${a}/asm/${w}/asm-${w}.jar" \
        ae4e6e10d59d0a1500317764b21881ad883f8550e33c66e6142f7032c6fb566c "${ASM_SIGNER}"; \
    fetch "${a}/asm-analysis/${w}/asm-analysis-${w}.jar" \
        3a91769287d0a186333d6e384e5d4eec37e4b8f705dcf920ff4aea4cc452fac2 "${ASM_SIGNER}"; \
    fetch "${a}/asm-commons/${w}/asm-commons-${w}.jar" \
        6a5095ec53726156a78b2cd2efd45bc4e877754eca7c234f61224a53d6bfa661 "${ASM_SIGNER}"; \
    fetch "${a}/asm-tree/${w}/asm-tree-${w}.jar" \
        2b15c3c1b288a9fad3bb2cd6d988ba9521554914ed1f2a2029141fa3f483154a "${ASM_SIGNER}"; \
    fetch "${a}/asm-util/${w}/asm-util-${w}.jar" \
        23fdffacdfc38f447cbd8b80e058f462451fa5d4709e437067d530fa6513579d "${ASM_SIGNER}"; \
    fetch "org/apache/commons/commons-lang3/3.18.0/commons-lang3-3.18.0.jar" \
        4eeeae8d20c078abb64b015ec158add383ac581571cddc45c68f0c9ae0230720 "${COMMONS_SIGNER}"; \
    fetch "org/apache/commons/commons-text/1.14.0/commons-text-1.14.0.jar" \
        121fce2282910c8f0c3ba793a5436b31beb710423cbe2d574a3fb7a73c508e92 "${COMMONS_SIGNER}"; \
    fetch "net/sf/jopt-simple/jopt-simple/4.9/jopt-simple-4.9.jar" \
        26c5856e954b5f864db76f13b86919b59c6eecf9fd930b96baa8884626baf2f5 "${JOPT_SIGNER}"; \
    rm -rf /tmp/* "${GNUPGHOME}"; \
    chmod -R a+rX /opt/pit

# Temurin 25 beside the base's Temurin 21 (#476), copied from the official Temurin 25 image that the user approved on
# 24 December 2026, pinned by the digest of its index. ForePass points JAVA_HOME at /opt/java/jdk25 for a module that
# compiles for Java 22 to 25. Every other module runs on JDK 21.
COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

USER 1000:1000
ENTRYPOINT ["/bin/sh", "-c", "exec \"${JAVA_HOME}/bin/java\" \"$@\"", "java", \
            "-cp", "/opt/pit/lib/*", "org.pitest.mutationtest.commandline.MutationCoverageReport"]
