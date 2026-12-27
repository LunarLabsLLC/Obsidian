# Obsidian roadmap

Status on 2026-12-13: **Core and product development are in progress.** Main includes the encrypted vault, self-hosted server, CLI, desktop and mobile apps, and browser extension. Some later-phase work has landed while platform acceptance and release gates remain open. No GitHub release or external audit has been published. Feature readiness lives in `docs/status.md` (local).

Phases match the PRD. A phase ends only when every exit criterion is met and recorded; dates are not promised.

## Current milestones

Work items are tracked in the Obsidian project in Scala Suite Plane ([#536](https://github.com/ScalaStudios/Obsidian/pull/536)). GitHub hosts source, pull requests, reviews and CI; the issue links below are kept for history.

| Area | Verified progress | Remaining gates |
| --- | --- | --- |
| Desktop and Linux packaging | The desktop unlock fix landed ([#525](https://github.com/ScalaStudios/Obsidian/pull/525)); it passed a real Flatpak test for local and account vaults, including tray Lock and Quit, and the patched Arch package built, co-installed with the note-taking app, and opened under Weston. AppImage icon aliases ([#538](https://github.com/ScalaStudios/Obsidian/pull/538)) and restored WebKit sandbox paths ([#540](https://github.com/ScalaStudios/Obsidian/pull/540)) landed; with the WebKit sandbox explicitly enabled, the web process ran in separate namespaces with seccomp. | Make WebKit isolation the AppImage default, exercise GNOME and KDE focus, and finish Windows Hello and native CI. [#33](https://github.com/ScalaStudios/Obsidian/issues/33) · [#81](https://github.com/ScalaStudios/Obsidian/issues/81) |
| Sync and sharing | CLI share links ([#506](https://github.com/ScalaStudios/Obsidian/pull/506)) and desktop share links with a browser recipient viewer ([#527](https://github.com/ScalaStudios/Obsidian/pull/527)) landed; the viewer passed real relay tests in Chromium and Firefox, including a 50 MiB Firefox attachment download. Interrupted QR device approval now resumes ([#533](https://github.com/ScalaStudios/Obsidian/pull/533)). Maintenance pulls and resumed uploads passed against SQLite and PostgreSQL on their branch. | Land the authenticated maintenance control ([#534](https://github.com/ScalaStudios/Obsidian/pull/534), open) and complete signed shared-vault membership. [#42](https://github.com/ScalaStudios/Obsidian/issues/42) · [#67](https://github.com/ScalaStudios/Obsidian/issues/67) · [#73](https://github.com/ScalaStudios/Obsidian/issues/73) |
| Extension and mobile | Android compact navigation and password generation landed ([#537](https://github.com/ScalaStudios/Obsidian/pull/537)) after a 42-test API 36 phone run. Encrypted extension state passed focused Chromium and Firefox checks on its branch. | Land encrypted extension state ([#530](https://github.com/ScalaStudios/Obsidian/pull/530), open). Complete hands-on TalkBack, hardware keyboard and predictive Back checks, physical-device runs, Safari delivery, and browser passkey conformance. [#36](https://github.com/ScalaStudios/Obsidian/issues/36) · [#115](https://github.com/ScalaStudios/Obsidian/issues/115) · [#462](https://github.com/ScalaStudios/Obsidian/issues/462) |
| Security Center and OTP | Desktop reported a synthetic password through its native Security Center window. One-time code setup QR codes landed ([#529](https://github.com/ScalaStudios/Obsidian/pull/529)). Consent and scheduling have native regression coverage on their branch. | Land consented, scheduled breach checks ([#526](https://github.com/ScalaStudios/Obsidian/pull/526), open) and verify QR scanning from a physical phone. Halo SSO and account-bound logout remain open. [#52](https://github.com/ScalaStudios/Obsidian/issues/52) · [#54](https://github.com/ScalaStudios/Obsidian/issues/54) · [#55](https://github.com/ScalaStudios/Obsidian/issues/55) |
| Release and audit | The release workflow now requires reproducible Linux payloads and a Cosign bundle per file ([#542](https://github.com/ScalaStudios/Obsidian/pull/542)); two independent Boat builds produced matching CLI and server binaries and archive, and the instance audit ledger can be exported and verified ([#531](https://github.com/ScalaStudios/Obsidian/pull/531)). | Exercise hosted OIDC signing, artifact transfer and publication under branch protection, publish signed SBOMs, and complete the external audit. [#56](https://github.com/ScalaStudios/Obsidian/issues/56) · [#57](https://github.com/ScalaStudios/Obsidian/issues/57) · [#285](https://github.com/ScalaStudios/Obsidian/issues/285) |

## Platform feasibility spikes (before the architecture is locked)

They are scoped and started in Phase 0 and finish in Phase 1. Their results gate the architecture lock at the end of Phase 1: a failed spike reopens the matching ADR decision. Each spike is throwaway code in `spikes/` with a written result.

| # | Spike | Question it answers | Decision it gates |
| --- | --- | --- | --- |
| S1 | iOS / macOS AutoFill credential provider calling the Rust core over UniFFI | Memory and cold start inside the extension; passkey registration and assertion end to end; AAGUID and BE/BS flags actually emitted; behaviour on iOS 18 and current macOS | Native Apple apps, minimum iOS 18 |
| S2 | Android `CredentialProviderService` (API 34+) plus `AutofillService` | Passkey create/get through Credential Manager; password fill in Chrome and in apps; StrongBox vs TEE reporting | Native Android, minimum versions |
| S3 | Safari web extension (macOS and iOS) | Password autofill from the extension; confirm passkeys cannot be served for the site's origin from the extension, and that the OS provider covers Safari | Safari passkeys via OS provider only |
| S4 | Chromium and Firefox MV3 extension with the WebAuthn shim | Page-world shim with isolated-world logic; `Permissions-Policy` honoured; Firefox event page lifecycle; native messaging to desktop | Extension architecture |
| S5 | Linux desktop: Tauri 2 on GNOME and KDE, Wayland and X11, Flatpak and AppImage | GlobalShortcuts portal (approval dialog behaviour on GNOME 48+), SNI tray, Secret Service and Secret portal, clipboard clearing, native-messaging host from Flatpak, Orca | Tauri on Linux |
| S6 | Core compiled to wasm in MV3 extensions and the web vault | `wasm-unsafe-eval` in extension CSP per browser; Argon2id `standard` time and memory in wasm; bundle size | Single core for web and extension |
| S7 | OPAQUE + Secret Key login and WebAuthn PRF | `opaque-ke` 4.x interop native ↔ wasm; PRF availability per browser and platform authenticator | ADR 0002 §3 |
| S8 | Windows: Tauri shell, Windows Hello gate, TPM/DPAPI key, plugin authenticator | Whether the passkey plugin needs package identity (MSIX) | Windows packaging |
| S9 | Server data layer | sqlx on SQLite and PostgreSQL with one repository layer; migrations both ways; two S3 implementations in CI | Server stack |
| S10 | (Only if the owner prefers Tauri on macOS) Embedding Swift AutoFill and Safari extension targets in a Tauri-built bundle | Signing, notarisation, extension discovery | macOS UI choice |

## Phases

### Phase 0: Discovery

- PRD, parity matrix, threat model, key-hierarchy requirements, architecture overview, ADRs 0001–0005 written.
- Owner approves: design direction, ADR 0001 stack, ADR 0002 key hierarchy and account mode, ADR 0003 server choice.
- Spikes S1–S9 scoped (question, pass/fail criteria, owner) and started (S10 only if needed).
- Toolkit bootstrap run for real after the first manifests exist; CI green on an empty workspace.

**Exit:** ADRs 0001–0003 move from Proposed to Accepted, subject to spike results; spikes S1–S9 are scoped and started.

### Phase 1: Core

- Core crates extracted from Astra and relabelled `obsidian/v1`; item model for all `VLT-02` types; custom fields; generator; OTP.
- Local encrypted vault with registry, commits, record-set digest, freshness anchor.
- Local CLI: create, unlock, CRUD, search, generate, TOTP, JSON output.
- Test vectors for every format in `spec/vectors/`, checked by an independent script.
- Fuzzing of every parser (CBOR, envelopes, otpauth, item payloads).

**Exit:** all vectors pass in Rust and the independent checker; fuzzers run in CI; internal crypto review of the core written down with findings closed; every spike has a written result and no spike failure is left unaddressed (architecture lock); `docs/status.md` updated with real levels.

### Phase 2: Sync and desktop

- `obsidian-server` with SQLite and PostgreSQL; accounts with OPAQUE + Secret Key; device enrolment, pairing, revocation, recovery kit and recovery hold.
- Sync with CAS, merge, receipts; attachments on fs and S3; optional SMTP.
- Desktop apps: Windows and Linux (Tauri), macOS (per ADR 0001 decision); biometric/keystore unlock; auto-lock; clipboard clearing.
- Importers: Bitwarden (JSON, password-protected encrypted JSON), Proton Pass, CSV. Encrypted export.

**Exit:** two devices stay consistent through scripted offline edits, conflicts and a rollback attempt by a test server (detected, not accepted); plaintext-canary test proves no vault plaintext in DB, logs or crash output; fresh self-hosted instance from docs in under 15 minutes on 1 vCPU / 1 GB, timed; Linux matrix (GNOME and KDE, Wayland and X11, Flatpak and AppImage) passes unlock and clipboard.

### Phase 3: Browser extension

- MV3 extension for Chrome, Edge, Brave, Firefox; Safari extension in the Apple app.
- Autofill on user gesture, save prompts, generator, TOTP after fill, passkey provider in Chromium and Firefox, native-messaging unlock via desktop.

**Exit:** autofill test corpus (login forms, iframes, cross-origin frames refused) passes in every browser; passkey registration and sign-in pass against a WebAuthn conformance test site in Chromium and Firefox; extension stores accept a build; independent review of the content-script and messaging boundary.

### Phase 4: Mobile and tablet

- iOS, iPadOS, Android apps; OS autofill and passkey providers; biometric unlock; iPad and Android tablet layouts.

**Exit:** passkeys and passwords fill through the OS provider on iOS 18+ and Android 14+; extension memory and cold-start budgets met (from S1); TestFlight and Play internal testing builds; accessibility pass on VoiceOver and TalkBack.

### Phase 5: Sharing, families, web

- Shared vaults, item sharing, share links, emergency access, families, safety numbers, web vault (static SPA) with its trust model shown to the person.

**Exit:** key-substitution test (malicious server swaps a UEK) caught on pinned contacts and by out-of-band invite checks; share revocation rotates keys and re-encrypts; emergency-access timing and collusion limit documented in-app; web vault served with CSP and SRI, build hash published.

### Phase 6: Organizations and instance admin

- Members, groups, custom roles with separation of duties, org policies (server and client parts), org log, server audit ledger with export, org recovery with member enrolment, instance admin console.

**Exit:** cross-tenant test suite passes on both dialects; policy downgrade and unsigned-policy tests refuse; org recovery flow visible in both logs and on the member's devices; admin console shows no vault data (tested).

### Phase 7: Developer

- SSH agent (Ed25519, ECDSA, RSA) on Linux, macOS, Windows with per-use approval; Git signing; `.env` items; `obsidian run`; secret references; service accounts; CI integrations.

**Exit:** OpenSSH and Git interop tests on all three OSes; service accounts cannot read unsealed vaults (tested); no unrestricted token exists (tested by enumerating credential types).

### Phase 8: Security Center and integrations

- Weak/reused/breached checks (k-anonymity), remaining importers (1PUX, LastPass, Dashlane, KDBX, browsers, Apple Passwords), Halo SSO and generic OIDC, SCIM, Astra otpauth handoff, Astra approvals if Astra Phase 5 has shipped.

**Exit:** importer round-trip corpus passes; SSO never unlocks a vault (test: SSO-only new device stays locked); back-channel logout and SSF trigger locks; breach checks send only hash prefixes (captured in a test).

### Phase 9: Hardening and 1.0

- External cryptography and application audit (owner approval, paid), fixes for all high and critical findings, reproducible and signed builds, accessibility audit to WCAG 2.2 AA, post-quantum suite decision, key transparency evaluation, complete docs.

**Exit:** published audit report; reproducible build verified by a second builder; SBOMs and cosign bundles on every artifact; every row in `docs/status.md` claimed for 1.0 is at least Security reviewed.

## Owner decisions

Decided on 2026-12-02: design direction (Mirror), ADR 0001 stack (Tauri on Windows and Linux, SwiftUI on Apple, Compose on Android, React web), ADR 0002 account mode (password + Secret Key with OPAQUE), org recovery and emergency access (#61), ADR 0003 new Rust server, ADR 0004 icons (Iconsax Free everywhere, vendored as code with a notice; Iconsax Pro only in native Apple and Android builds after written confirmation, #59), ADR 0007 monorepo.

Subsequent decisions:

- Obsidian remains self-hosted first. Scala Studios has no public managed instance planned. [#60](https://github.com/ScalaStudios/Obsidian/issues/60)
- Keep the name Obsidian. Scala Studios does not claim a trademark on the name. [#63](https://github.com/ScalaStudios/Obsidian/issues/63)
- The repository is licensed under the LunarLabs Open Source License (LOSL) 1.0, which replaced GPL-3.0. [#62](https://github.com/ScalaStudios/Obsidian/issues/62) · [License](LICENSE)
