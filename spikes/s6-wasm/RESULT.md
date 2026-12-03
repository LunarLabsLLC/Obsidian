# Spike S6: core compiled to wasm for MV3 extensions and the web vault

- Issue: #10. Branch `spike/wasm-opaque` (from `feat/core-integration` at `1b7f084`). Run 2026-12-02/03.
- Question (ROADMAP): does `wasm-unsafe-eval` work in the extension CSP per browser; what do Argon2id `standard` time and memory cost in wasm; how big is the bundle.
- Gates: "single core for web and extension" (ADR 0001).
- Verdict: **PASS** for the gated question on Chromium and Firefox. Safari, Edge, Brave and low-end devices were not run (see "Not covered"). `obsidian-vault`'s store links but does not run in the browser as written (criterion 8, stretch, FAIL).

## Criteria

Set at the start of the spike and written up afterwards. The size limits were set after the first size number came out, so they are a budget, not a blind prediction.

| # | Criterion | Result |
| --- | --- | --- |
| 1 | `obsidian-crypto`, `-account`, `-model`, `-keys`, `-generator` build and link for `wasm32-unknown-unknown` through `wasm-bindgen`, with no source change in any product crate | **PASS**. Only the spike's leaf crate selects getrandom backends |
| 2 | All randomness comes from `crypto.getRandomValues`, for every getrandom major version in the graph; no silent fallback | **PASS**. See "CSPRNG" |
| 3 | Argon2id output in wasm equals the native output byte for byte, both profiles, both browsers | **PASS** |
| 4 | Argon2id `standard` median ≤ 1000 ms and peak wasm memory ≤ 128 MiB on the reference machine, in a page and in the extension background, Chromium and Firefox | **PASS**: ~200 ms, 88.5 MiB |
| 5 | Optimised `.wasm` ≤ 1 MiB brotli with the generator, ≤ 300 KiB brotli without it | **PASS**: 739 KiB and 112 KiB |
| 6 | Chromium MV3 service worker loads the wasm with `script-src 'self' 'wasm-unsafe-eval'` and runs a key derivation; the same build without `'wasm-unsafe-eval'` is refused | **PASS** |
| 7 | Firefox MV3 background (event page) does the same | **PASS** |
| 8 | Stretch: `obsidian-vault` builds for wasm and creates a store in the browser | **FAIL**: builds and links, store creation fails at runtime |

## Method

- Toolchain from `rust-toolchain.toml` (1.99.1) plus `rustup target add wasm32-unknown-unknown`.
- Pinned tools, downloaded from the GitHub releases and checked against the published SHA-256: `wasm-bindgen` CLI 0.2.130 (matches the `wasm-bindgen = "=0.2.130"` crate), binaryen `wasm-opt` version 133.
- Spike workspace `spikes/` (own `Cargo.toml` and `Cargo.lock` seeded from the root lockfile, so the core resolves to the same versions). Release profile: `opt-level = "s"`, LTO, one codegen unit, `panic = "abort"`, `strip = "debuginfo"`.
- `spikes/s6-wasm/src/lib.rs` exports one or two functions per crate: Argon2id via `obsidian_crypto::derive_password_key` (returns SHA-256 of the key, never the key), 32 random bytes, an OPAQUE registration start, password generation and zxcvbn score, and an item sealed and opened with `obsidian-keys` over an `obsidian-model` item.
- Build: `spikes/s6-wasm/build.sh [vault]` = `cargo build -p s6-wasm --target wasm32-unknown-unknown --release`, then `wasm-bindgen --target web`, then `wasm-opt -Oz`, then sizes with `gzip -9` and `brotli -q 11`.
- Browsers: system Chromium 157.0.8103.78 and Firefox 160.0 (Arch packages), headless, fresh temporary profile per run. Pages and extensions POST their results to `spikes/serve.ts` (Bun 1.3.14, binds 127.0.0.1 only); `spikes/run-browser.sh` starts the browser, waits for the result, kills it and deletes the profile.
- Page bench: `spikes/s6-wasm/web/bench.html?runs=5`. Times are `performance.now()` around one call; memory is `WebAssembly.Memory.buffer.byteLength` after the call (wasm memory only grows, so this is the peak of the instance).
- Extension: `spikes/s6-wasm/extension/` with `manifest.chromium.json` (`background.service_worker`, `type: module`) and `manifest.firefox.json` (`background.scripts`, `type: module`, gecko id). `assemble.sh` writes four unpacked builds: each browser with and without `'wasm-unsafe-eval'`. Chromium loads them with `--load-extension` (plus `--disable-features=DisableLoadExtensionCommandLineSwitch`); Firefox with `web-ext@10.8.0 run` as a temporary add-on in a temporary profile.
- Reference machine: AMD Ryzen 7 7700X (8 cores, 16 threads), 32 GB, Linux 7.3.

## Numbers

### Size (after `wasm-bindgen`, `.wasm` only)

| Build | Before `wasm-opt` raw / gzip / brotli | After `wasm-opt -Oz` raw / gzip / brotli |
| --- | --- | --- |
| crypto + account + model + keys + generator (default) | 2,898,377 / 988,840 / 787,885 | **2,252,517 / 935,653 / 756,378** |
| same without generator (`--no-default-features`) | 485,126 / 159,143 / 132,936 | **326,313 / 141,479 / 114,655** |
| default + `obsidian-vault` (bundled SQLite through `sqlite-wasm-rs`) | 5,117,022 / 1,737,166 / 1,346,793 | 3,789,467 / 1,616,932 / 1,287,439 |

- JS glue `core.js`: 16,310 bytes raw, 3,292 brotli.
- The generator is 85% of the default bundle: zxcvbn's frequency dictionaries and the passphrase word list (about 1.9 MB raw, 640 KB brotli). Everything security-critical (Argon2id, XChaCha20-Poly1305, HPKE, Ed25519, OPAQUE, item model, key wrapping) fits in 115 KB brotli.
- `wasm-opt -Os` instead of `-Oz` gave 2,263,794 raw / 756,002 brotli; no meaningful difference.

### Argon2id (password "correct horse battery staple", salt 16 × `0x07`)

| Where | `constrained` (19 MiB, t=2, p=1) | `standard` (64 MiB, t=3, p=4) | Wasm memory after |
| --- | --- | --- | --- |
| Native release (`cargo test -p s6-wasm --release`) | 24–27 ms | 127–134 ms (median 131) | n/a |
| Chromium 157 page | median 38 ms (43, 31, 38, 43, 36) | **median 201 ms** (185, 177, 232, 250, 201) | 24.4 MiB → **88.5 MiB** |
| Firefox 160 page | median 32 ms (43, 34, 31, 32, 32) | **median 200 ms** (236, 200, 199, 191, 200) | 24.4 MiB → **88.5 MiB** |
| Chromium MV3 service worker | 43 ms | 175 ms | not recorded |
| Firefox MV3 event page | 42 ms | 202 ms | not recorded |

- Wasm is about 1.5× native. Both browsers produced `8b1e9317…f3a7` (`standard`) and `c9c77d8f…f844` (`constrained`), the same SHA-256 of the derived key as native.
- `p = 4` runs its lanes one after another in wasm: there are no wasm threads without cross-origin isolation (`crossOriginIsolated` was false). The times above already include that.
- Module init (`init()`, streaming compile of 2.25 MB): 21 ms Chromium page, 30 ms Firefox page, 12 ms Chromium worker, 32 ms Firefox background.
- The instance starts at 2.25 MiB and stays at 88.5 MiB after one `standard` derivation; wasm memory never shrinks.

### CSPRNG

- The graph has two getrandom lines: 0.4.3 (RustCrypto 0.11-era crates used by `obsidian-crypto`) and 0.2.17 (`rand_core 0.6`, pulled by `opaque-ke 4.0.1` → `elliptic-curve 0.13`, and used for `OsRng` in `obsidian-account`'s OPAQUE calls).
- On `wasm32-unknown-unknown` neither compiles without a backend. The spike's leaf crate enables `getrandom 0.4` feature `wasm_js` (0.4 needs no `--cfg` flag any more) and `getrandom 0.2` feature `js`. Feature unification turns them on for the core crates; no product crate changed.
- Both call `crypto.getRandomValues` in the browser (`__wbg_getRandomValues` import in `core.js`). The 0.2 `js` backend also carries a Node `randomFillSync` path, unused in browsers.
- Two calls to `random_hex()` returned different 32-byte values in every run; OPAQUE registration start (`rand_core 0.6` `OsRng`) returned its 32-byte request.

### Extension CSP

| Browser | With `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'` | With `script-src 'self'; object-src 'self'` |
| --- | --- | --- |
| Chromium 157, service worker | Works: init 12 ms, item round trip, `standard` 175 ms, fingerprint matches | `CompileError: WebAssembly.instantiateStreaming(): ... violates the following Content Security policy directive because neither 'wasm-eval' nor 'unsafe-eval' is an allowed source of script ... "script-src 'self'"` |
| Firefox 160, event page | Works: init 32 ms, item round trip, `standard` 202 ms, fingerprint matches | `CompileError: call to WebAssembly.instantiateStreaming() blocked by CSP` |

- First attempt in Chromium produced nothing: a module service worker may not use top-level `await`, and the worker failed silently. Wrapping the body in an `async` function fixed it. The extension code must keep that rule.

### `obsidian-vault` (criterion 8)

- Builds once `sqlite-wasm-rs 0.6.3` gets its `wasm-bindgen` host feature (rusqlite 0.43 already switches to `sqlite-wasm-rs` on this target; without the feature the link fails on five `rust_sqlite_wasm_host_*` symbols).
- `VaultStore::create(":memory:", Protection::Password(..))` returns `VaultError::Storage` in both browsers. `store/db.rs` creates the database file with `std::fs` (`DirBuilder`, `OpenOptions`, Unix permissions) before SQLite opens it, and `std::fs` is unsupported on `wasm32-unknown-unknown`. The store also reads `SystemTime::now()` and `Instant::now()`, which panic on this target, so fixing the file path alone would not be enough.

## Not covered

- Safari (macOS and iOS): no Apple hardware here. Spike S3 owns the Safari extension; Safari's handling of `'wasm-unsafe-eval'` in extension CSP stays unconfirmed.
- Edge, Brave and branded Google Chrome: not run. They share Chromium's engine, but branded Chrome 137+ ignores `--load-extension`, so loading there needs `chrome://extensions` or a policy.
- Low-end devices and phones. A CDP `Emulation.setCPUThrottlingRate` run (4× and 6×) did not slow the wasm call at all (190 and 212 ms), so it is not a valid proxy and its numbers are not used.
- Service-worker lifetime: whether Chromium terminates a worker holding 88.5 MiB of wasm memory sooner, and how long re-init takes after a restart in normal use.
- Store review: Chrome Web Store and AMO acceptance of a wasm binary (AMO requires the source, ADR 0001).

## What it means for ADR 0001 and ADR 0002

- **ADR 0001 "single core for web and extension" holds** for Chromium and Firefox: the same Rust crates, unmodified, run in a page, an MV3 service worker and an MV3 event page, and give native-identical results.
- `obsidian-wasm` (ADR 0001's web binding crate) must own the getrandom backend choice: `getrandom 0.4` `wasm_js` and, while `opaque-ke 4.x` is in the graph, `getrandom 0.2` `js`. Moving to `opaque-ke 5` (see ADR 0002 note 15) should drop the 0.2 line.
- Ship the zxcvbn strength estimator separately from the crypto core (a second wasm module loaded only on screens that rate passwords), or the extension pays 640 KB brotli for every cold start.
- Extension CSP is exactly `script-src 'self' 'wasm-unsafe-eval'; object-src 'self'` for both browsers; no `'unsafe-eval'` is needed.
- No top-level `await` in the service-worker module.
- Run Argon2id in its own short-lived instance (or a dedicated worker) and drop it afterwards, so the 64 MiB block memory does not stay resident in the main instance for the session.
- Before the extension can hold a local vault, `obsidian-vault`'s store needs a storage and clock seam: no `std::fs` on wasm, a SQLite VFS (OPFS or IndexedDB-backed, e.g. `sqlite-wasm-vfs`) and an injected clock. The web vault keeps no local store (ADR 0002 §2), so it is not blocked; the extension is.
- **ADR 0002**: the `standard` Argon2id profile is affordable in wasm on a desktop (about 200 ms, 88.5 MiB). The `constrained` profile stays as the fallback for weak devices; the low-end number is still open. No libsodium fallback is needed for the web.

## Reproduce

```sh
rustup target add wasm32-unknown-unknown
export PATH=<dir with wasm-bindgen 0.2.130 and wasm-opt 133>:$PATH
spikes/s6-wasm/build.sh                 # default build into spikes/s6-wasm/pkg
NO_DEFAULT=1 spikes/s6-wasm/build.sh    # without the generator
spikes/s6-wasm/build.sh vault           # with obsidian-vault
cargo test --manifest-path spikes/Cargo.toml -p s6-wasm --release -- --nocapture   # native reference
PORT=47613 bun spikes/serve.ts &
spikes/run-browser.sh chromium "http://127.0.0.1:47613/s6-wasm/web/bench.html?runs=5" spikes/target/results.jsonl
spikes/run-browser.sh firefox  "http://127.0.0.1:47613/s6-wasm/web/bench.html?runs=5" spikes/target/results.jsonl
spikes/s6-wasm/extension/assemble.sh
spikes/run-browser.sh chromium-ext "$PWD/spikes/target/extensions/chromium-wasm" spikes/target/results.jsonl
spikes/run-browser.sh firefox-ext  "$PWD/spikes/target/extensions/firefox-wasm"  spikes/target/results.jsonl
```

The extension posts to the fixed port 47613.
