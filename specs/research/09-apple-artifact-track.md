<!--
SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
SPDX-FileCopyrightText: 2026 Outcrop Inc
SPDX-License-Identifier: GPL-3.0-or-later
Repository: forepass
File GUID: e790774e-cfc3-400c-9f9d-18566fbfcd6b
Created: 2026
-->

<!-- AGENT: Research step 9 output. The Apple artifact track. It checks a
built package for macOS, iOS, and iPadOS, not the source. The owner added this
step on 10 December 2026. The sample is the rapid repository. The checks ran on
a real built CropPrint.app. Row identifiers such as T02-14 refer to
specs/research/01-taxonomy.md. -->

# ForePass research step 9: the Apple artifact track

## Purpose

The code track and the live track check source and a running service. This track checks the built package. A built Apple package can fail in ways the source cannot show: an unsigned or un-notarized bundle, a missing hardened runtime, a broad entitlement, a privileged helper, an embedded secret, or an undeclared component.

The owner added this step on 10 December 2026. It checks built packages for macOS, iOS, and iPadOS. Linux, Android with ChromeOS, and Windows are on hold, in issues 1, 2, and 3. Apple targets need Swift, a tier 3 language, and this track is its own track, run on macOS.

The checks are:

- Signatures and notarization.
- The hardened runtime.
- Entitlements.
- Privileged components, such as helpers, daemons, XPC services, and system extensions.
- Embedded secrets.
- A component list of the package.
- SLSA provenance.
- Optional runtime checks in a macOS virtual machine and the Simulator.

## The sample

The `rapid` repository holds three Apple applications: CropPrint, Composure, and Monoleaf, each for macOS and for iOS and iPadOS. Their configuration is already careful:

- **Entitlements.** CropPrint holds the app sandbox, user-selected file access, app-scope bookmarks, and the network client. These are least-privilege. There is no `disable-library-validation`, no `get-task-allow` in release, and no broad temporary exception.
- **Export compliance.** `ITSAppUsesNonExemptEncryption` is `false`, so the bundle declares the encryption exemption.
- **Privacy manifest.** Each application ships `PrivacyInfo.xcprivacy`, in the source and in the built bundle.
- **Distribution method.** The export options set `developer-id` with automatic signing, so the release artifact is a Developer ID build that notarization covers.

## The checks run on a real built bundle

The checks ran against `CropPrint.app`, a local release build in the repository's `DerivedData`. The Apple toolchain on macOS supplied the readings.

| Check | Command | Result on the local build |
|---|---|---|
| Signature | `codesign -dv --verbose=4` | `adhoc, linker-signed`, `TeamIdentifier not set`, sealed resources none |
| Signature validity | `codesign --verify --deep --strict` | "code object is not signed at all" |
| Gatekeeper | `spctl -a -t exec` | Rejected, "no usable signature" |
| Notarization | `xcrun stapler validate` | No ticket stapled |
| Hardened runtime | the `runtime` flag in `codesign` | Absent |
| Entitlements | `codesign -d --entitlements` | None embedded in this ad-hoc build |
| Privileged components | the bundle's `XPCServices`, `PlugIns`, and `Library` | None |
| Component list | `otool -L` | System libraries only, no third-party dylib |

This is the right signal. A local build is ad-hoc signed, not hardened, and not notarized, which the track reports as not ready for distribution. A real run targets the distribution artifact, the Developer ID build that the export step produces, and confirms the signature, the hardened runtime, and the notarization ticket there. The track separates a development build from a release artifact, which the source alone cannot do.

## The check list, tools, and levels

| # | Check | Tool | Class | Level | Static or runtime |
|---|---|---|---|---|---|
| A1 | Signature present, Developer ID, resources sealed | `codesign` | Apple toolchain | L1 | Static |
| A2 | Notarization ticket stapled, Gatekeeper accepts | `xcrun stapler`, `spctl` | Apple toolchain | L1 | Static |
| A3 | Hardened runtime on, library validation on | `codesign` flags | Apple toolchain | L1 | Static |
| A4 | Entitlements least-privilege, no dangerous exception | `codesign -d --entitlements`, `plutil` | Apple toolchain | L2 | Static. A rule set names the dangerous entitlements |
| A5 | Privileged components declared and signed: helpers, daemons, XPC, system extensions | bundle layout, `codesign` on each | Apple toolchain | L2 | Static |
| A6 | Embedded secrets in resources and the binary | TruffleHog, gitleaks, `strings` | A | L1 | Static |
| A7 | Component list of the bundle, frameworks and dylibs | Syft, `otool -L` | A and Apple toolchain | L1 | Static |
| A8 | Privacy manifest present and complete | file presence, `plutil` | Apple toolchain | L2 | Static |
| A9 | Export-compliance declaration present | `plutil` on `Info.plist` | Apple toolchain | L2 | Static |
| A10 | SLSA provenance for the artifact | the build attestation | A | L2 | Static |
| A11 | Optional runtime behaviour: network, file access, injected instrumentation | Frida, the Simulator, a macOS virtual machine | A | L3 | Runtime, optional |

The static iOS package, an `.ipa`, can also go to MobSF, an open-source mobile security framework, for binary protections and transport security. Step 9 names MobSF as a candidate and leaves its license check and adoption to the tool survey of a later draft.

## H-26 returns

The taxonomy dropped H-26, the Apple privacy manifest and export-compliance check, because Swift is tier 3 and step 2 had not decided. This track brings it back as checks A8 and A9, at level L2, through a file-presence and a plist check. The sample satisfies both, so the first finding is a clean pass, which is a valid result.

## Gaps

| # | Gap | Lowest level | Note |
|---|---|---|---|
| A-G1 | The Apple toolchain is macOS-only and Apple-proprietary, not an OSI license | L1, with a platform note | `codesign`, `spctl`, `stapler`, `otool`, and `plutil` are the authoritative tools. ForePass runs this track only on macOS, which it already supports. There is no class A replacement for signature and notarization reading |
| A-G2 | A dangerous-entitlement rule set does not exist yet | L2 | ForePass writes the rule set: the entitlements that widen the attack surface, such as `disable-library-validation`, `get-task-allow` in release, and broad temporary exceptions |
| A-G3 | The runtime checks need a macOS virtual machine and the Simulator | L3, optional | The same isolation rules as the AI exploration track. Off by default |

## Effects on ForePass

| # | Effect | Where it goes |
|---|---|---|
| F1 | ForePass adds an artifact track beside the code, live, and cloud tracks. For Apple targets it checks the built package for the signature, notarization, the hardened runtime, entitlements, privileged components, embedded secrets, a component list, the privacy manifest, export compliance, and SLSA provenance. It runs on macOS and uses the Apple toolchain | Draft 4, new section "Artifact track" |
| F2 | The artifact track separates a development build from a distribution artifact. It reports a development build as not ready for distribution, and confirms a release artifact's signature, hardened runtime, and notarization. H-26 returns as checks A8 and A9 | Draft 4, "Artifact track", and the taxonomy |

## Questions for the owner

| # | Question | Proposed answer |
|---|---|---|
| Q1 | Accept the Apple artifact track and its eleven checks, run on macOS with the Apple toolchain? | Yes |
| Q2 | Accept that the Apple toolchain is not class A, as an exception for this track, because no class A tool reads a signature or a notarization ticket? | Yes. The track runs only on macOS, and the tools ship with Xcode |
| Q3 | Keep the runtime checks, A11, optional and off by default, in a macOS virtual machine and the Simulator? | Yes |
