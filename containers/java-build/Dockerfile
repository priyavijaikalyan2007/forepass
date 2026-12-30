# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 7122f450-0f15-4bae-b799-5a10c5af3d5e
# Created: 2026

# The image of ForePass's own Java build (#447, decision D42). It adds Apache
# Maven to the pinned Temurin JDK. ForePass uses Maven to download a target's
# dependencies, with the network grant, and then to compile a copy of the
# target with no network. For a Gradle build (#467), the image holds Gradle's
# release keys, and ForePass runs the Gradle release that the target's wrapper
# names, after it checks that release's signature.
#
# The image holds three JDKs: Temurin 21 from the base, Temurin 25 in
# /opt/java/jdk25 (#476), and Temurin 17 in /opt/java/jdk17 (#484). Each is
# copied from its official Temurin image. The user approved the Temurin 25 image
# on 24 December 2026, eight days after its build, and the Temurin 17 image on
# 27 December 2026, eleven days after its build. A build that asks for Java 22
# to 25 compiles on JDK 25. Only Gradle uses JDK 17: a Gradle toolchain that
# asks for Java 17 or older gets it, since a Groovy compiler reads the classes of
# the JDK that it runs on. The image also holds git, so a Gradle task that calls
# git reads a repository of one commit (#475).
#
# The base image is pinned by digest. The user approved this build on
# 29 December 2026 (#500), and it meets the seven-day rule. Maven is pinned by
# version and SHA-512, and its PGP signature must come from the release key checked in beside this file. That key is the
# one that signed Maven 3.10.3, and it is in the Apache Maven KEYS file.

FROM eclipse-temurin:21-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630

# Ubuntu's git package, pinned by version, from Ubuntu's signed archive. The user approved this version on
# 24 December 2026. Ubuntu published it on 1 December 2026. apt.txt pins git and each package that it adds or
# changes, such as git-man, by exact version, and the build fails when apt changes any other package (#519).
ARG GIT_VERSION=1:2.43.0-1ubuntu7.5

COPY apt.txt /tmp/forepass-apt.txt
RUN set -eu; \
    grep -qx "git=${GIT_VERSION}" /tmp/forepass-apt.txt; \
    sed -e '/^#/d' -e '/^$/d' /tmp/forepass-apt.txt > /tmp/forepass-pins; \
    sort -o /tmp/forepass-pins /tmp/forepass-pins; \
    dpkg-query -W -f '${Package}=${Version}\n' > /tmp/forepass-before; \
    sort -o /tmp/forepass-before /tmp/forepass-before; \
    apt-get update; \
    xargs apt-get install --yes --no-install-recommends < /tmp/forepass-pins; \
    dpkg-query -W -f '${Package}=${Version}\n' > /tmp/forepass-after; \
    sort -o /tmp/forepass-after /tmp/forepass-after; \
    comm -13 /tmp/forepass-before /tmp/forepass-after > /tmp/forepass-changed; \
    if ! cmp -s /tmp/forepass-pins /tmp/forepass-changed; then \
        echo 'apt changed other packages than apt.txt names:' >&2; \
        diff /tmp/forepass-pins /tmp/forepass-changed >&2 || true; \
        exit 1; \
    fi; \
    rm -rf /var/lib/apt/lists/* /tmp/forepass-*; \
    git --version

COPY --from=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 \
    /opt/java/openjdk /opt/java/jdk25

COPY --from=eclipse-temurin:17-jdk-noble@sha256:e1023fefc4dc08fe5d48911edd23a43534c131cd06565857761a6485c59066c4 \
    /opt/java/openjdk /opt/java/jdk17

ARG MAVEN_VERSION=3.10.3
ARG MAVEN_SHA512=7d3df2acfb4fd2a6e0e2bd19509e336484cc7c205e6c26bdba4cf5656a6513ee64d97e8de0350eb484b8e905c9b4b0058b9a14086293fed788599b593a3c16ff
ARG MAVEN_KEY=88BE34F94BDB2B5357044E2E3A387D43964143E3

COPY maven-release-key.asc /tmp/maven-release-key.asc

RUN set -eu; \
    base="https://repo1.maven.org/maven2/org/apache/maven/apache-maven/${MAVEN_VERSION}"; \
    file="apache-maven-${MAVEN_VERSION}-bin.tar.gz"; \
    cd /tmp; \
    curl -fsSL --proto '=https' -o "${file}" "${base}/${file}"; \
    curl -fsSL --proto '=https' -o "${file}.asc" "${base}/${file}.asc"; \
    echo "${MAVEN_SHA512}  ${file}" | sha512sum -c -; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /tmp/maven-release-key.asc; \
    gpg --batch --status-fd 1 --verify "${file}.asc" "${file}" > /tmp/verify.status; \
    grep -q "^\[GNUPG:\] VALIDSIG ${MAVEN_KEY} " /tmp/verify.status; \
    mkdir -p /opt/maven; \
    tar -xzf "${file}" -C /opt/maven --strip-components=1; \
    ln -s /opt/maven/bin/mvn /usr/local/bin/mvn; \
    rm -rf /tmp/*

# The Maven goals that ForePass runs itself, held in a read-only repository so that no run downloads them. A
# throwaway project runs each goal once, which downloads the plugin and what it needs from Maven Central. The
# strict checksum option, -C, fails the build on a checksum that does not match Maven Central's. The jars of the
# two plugins must also match the SHA-256 below, taken on 20 December 2026. Maven's default lifecycle
# plugins for this version come with them. ForePass reads this repository through Maven's chained local
# repository, -Dmaven.repo.local.tail, behind the writable repository of each run.
RUN set -eu; \
    mkdir -p /tmp/p; \
    printf '%s' '<project><modelVersion>4.0.0</modelVersion><groupId>forepass</groupId><artifactId>bake</artifactId><version>1</version></project>' > /tmp/p/pom.xml; \
    cd /tmp/p; \
    m="mvn -B -ntp -C -Duser.home=/tmp -Dmaven.repo.local=/opt/forepass/m2"; \
    dep="org.apache.maven.plugins:maven-dependency-plugin:3.11.0"; \
    ${m} org.apache.maven.plugins:maven-help-plugin:3.6.0:effective-pom -Doutput=/tmp/effective.xml; \
    ${m} "${dep}:go-offline"; \
    ${m} "${dep}:resolve"; \
    ${m} "${dep}:build-classpath" -Dmdep.outputFile=/tmp/classpath.txt; \
    ${m} "${dep}:get" -Dartifact=org.apache.maven.plugins:maven-help-plugin:3.6.0; \
    plugins=/opt/forepass/m2/org/apache/maven/plugins; \
    echo "e37a8fc9ff47435cc6bda257a4501cf79626c8115610ba33c77775ce23b4c3b7  ${plugins}/maven-dependency-plugin/3.11.0/maven-dependency-plugin-3.11.0.jar" | sha256sum -c -; \
    echo "cf0e17c21d1329bf1ff83b098a46e6b5420cbd2bf97feb14c369b240585dc024  ${plugins}/maven-help-plugin/3.6.0/maven-help-plugin-3.6.0.jar" | sha256sum -c -; \
    rm -rf /opt/forepass/m2/.locks /tmp/*; \
    chmod -R a+rX /opt/forepass

# The build runs as the host user, who has no entry in the passwd file, on a
# read-only root. So the home folder and the local repository point at the
# writable work mount, which the runner sets per run.
ENV MAVEN_HOME=/opt/maven
# The javac wrapper that records the arguments of each compile, for the Error Prone pass (#449). It runs the
# JDK's own javac after the record.
COPY --chmod=0755 javac-record /opt/forepass/bin/javac

# Gradle's release keys, current and previous, from gradle.org/keys on 24 December 2026 (#467). ForePass's Gradle
# build downloads the Gradle release that a target's wrapper names, and checks its PGP signature against these keys
# on each run. The build fails here unless the file holds the two primary keys that gradle.org/keys lists.
COPY gradle-release-keys.asc /opt/forepass/gradle/release-keys.asc
RUN set -eu; \
    export GNUPGHOME=/tmp/gnupg; \
    mkdir -m 700 "${GNUPGHOME}"; \
    gpg --batch --quiet --import /opt/forepass/gradle/release-keys.asc; \
    gpg --batch --with-colons --fingerprint > /tmp/keys.txt; \
    grep -q "^fpr:::::::::EA96F38569C044AAEF7FCF732887F479B0B9771A:" /tmp/keys.txt; \
    grep -q "^fpr:::::::::1BD97A6A154E7810EE0BC832E2F38302C8075E3D:" /tmp/keys.txt; \
    chmod -R a+rX /opt/forepass/gradle; \
    rm -rf /tmp/*

RUN mvn --version; /opt/java/jdk25/bin/java -version; /opt/java/jdk17/bin/java -version
