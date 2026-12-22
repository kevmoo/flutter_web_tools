CLI, library, and agent skill to audit deployed Flutter web and WebAssembly
(`--wasm`) applications—covering static Wasm binary inspection, payload sizes,
headless Chrome CDP runtime and accessibility probing, HTTP caching headers, and
Firebase Hosting `--web-content-hash` configuration.

## Install

Install the `flutter_web_audit` CLI directly from Git with `dart install`:

```sh
dart install 'flutter_web_audit@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/flutter_web_audit}}'
```

Or run from a local checkout with `dart run bin/flutter_web_audit.dart` inside
`pkgs/flutter_web_audit/`.

## Agent Skill Quickstart

This repository bundles a reusable AI agent skill at
[skills/flutter-web-audit/SKILL.md](../../skills/flutter-web-audit/SKILL.md)
teaching a cheap-first 4-tier audit funnel:

1. **Tier 0 (Static, `< 5s`, 0 Chrome)**: run
   `flutter_web_audit static --json <url>` first and inspect the compact JSON
   scorecard.
2. **Tier 1 (Chrome CDP)**: escalate to `flutter_web_audit probe --json <url>`
   (with optional `--warm`, `--a11y-focus`), or run Tier 0 -> Tier 1 end-to-end
   with `flutter_web_audit audit --json <url>` (auto-following wrapper
   `<iframe>` targets and tagging SwiftShader software rendering).
3. **Tier 2 (White-Box Source)**: trigger targeted local size, asset, or V8 CPU
   profiling only when source is available.
4. **Tier 3 (Synthesis)**: split **App-Actionable Wins** from **Platform Rough
   Edges** deduplicated against `flutter/flutter` and `dart-lang/sdk`.

## Commands

### `static`

Runs a fast (`< 5s`), browser-free Tier 0 static audit against a deployed
Flutter web URL:

- Detects standalone Flutter hosts, marketing-wrapper `<iframe>` embeds,
  Cloudflare Rocket Loader, and JS-hydrated SPA shells (flagging
  `needs_tier1_wrapper_resolution` to avoid false failures).
- Audits `_flutter.buildConfig`, COOP/COEP headers, deferred `.wasm` splits,
  HTTP caching posture (`optimal` / `optimizable` / `suboptimal` / `broken`,
  including grouped GitHub Pages `CH-HOST-01` host-locked TTLs), MIME and
  compression headers, `FontManifest.json`, and Brotli vs. decoded payload sizes
  (`main.dart.wasm`, `skwasm.wasm` / `canvaskit.wasm`, `main.dart.js`).
- Inspects `main.dart.wasm` directly in pure Dart for WasmGC features
  (`wasm:js-string`, JS-tag exception handling), unstripped `name` sections,
  `sourceMappingURL` availability (`HEAD`), embedded base64 TTF/OTF fonts,
  inline SVG paths, and eager grammar/locale clusters.
- Splits every finding into `app` vs. `platform` ownership (with upstream issue
  links where applicable) as a Markdown scorecard or compact JSON (`--json`).

```sh
flutter_web_audit static https://example.web.app
flutter_web_audit static --json https://example.web.app
flutter_web_audit static --allow-private-ips http://127.0.0.1:8080
```

Options:

- `-u, --url`: Target URL (also accepted as a positional argument).
- `--json`: Emit compact machine-readable JSON instead of the Markdown
  scorecard.
- `--[no-]content-hash`: Enforce strict `--web-content-hash` rules even when
  unhashed entrypoints are served (default: off; hashed builds auto-detected).
- `--allow-private-ips`: Allow auditing loopback, private, and link-local IPs
  (default: off for SSRF protection).
- `--[no-]wasm`: Require a `dart2wasm` build target in `flutter_bootstrap.js`
  (default: on).
- `--timeout`: Per-request HTTP timeout in seconds (default: `15`).

Exit codes: `0` (no `fail` findings), `1` (at least one `fail` finding or fatal
error), `64` (invalid usage).

### `probe`

Runs a Tier 1 headless Chrome CDP runtime, boot-timing, and accessibility/IME
probe against a deployed Flutter web URL:

- Measures cold boot timing (`<flutter-view>`, `<canvas>`, first post-boot
  `rAF`), wire bytes, duplicate asset fetches, V8/Skwasm heap usage, and active
  runtime fingerprint (`skwasm` vs. `canvaskit`, `crossOriginIsolated`, and
  WebGL2 renderer—tagging SwiftShader/software rendering so software stalls are
  never blamed on app code).
- Activates `<flt-semantics-placeholder>` to audit CDP
  `Accessibility.getFullAXTree` and `<flt-semantics>` nodes (missing structural
  roles, stuttered labels, unlabeled inputs, root `menubar`), checks
  `<flt-text-editing-host>` for off-screen IME traps, and dispatches real CDP
  `Tab`/`Shift+Tab`/`Escape` events to detect keyboard traps (`WCAG 2.1.2`) and
  `silentReparentBlur` focus drops.
- Supports optional 2-launch cold vs. warm disk-cache reload comparison
  (`--warm`) and WCAG 1.4.11 canvas focus-ring contrast sampling
  (`--a11y-focus`).

```sh
flutter_web_audit probe https://example.web.app
flutter_web_audit probe --json --warm --a11y-focus https://example.web.app
```

Options:

- `-u, --url`: Target URL (also accepted as a positional argument).
- `--json`: Emit compact machine-readable JSON report.
- `--warm`: Run 2-launch cold + warm disk-cache comparison using a shared temp
  `--user-data-dir` (default: off).
- `--a11y-focus`: Sample up to 12 focusable controls for WCAG 1.4.11 canvas
  focus-ring contrast (default: off).
- `--viewport`: Viewport `<width>x<height>` (default: `1440x900`).
- `--chrome-binary`: Explicit path to Chrome/Chromium executable (auto-detected
  from `CHROME_EXECUTABLE` and standard local installs when omitted).
- `--allow-private-ips`: Allow probing loopback, private, and link-local IPs
  (default: off for SSRF protection).
- `--timeout`: Readiness/probe timeout in seconds (default: `25`).

Exit codes: `0` (no `fail` findings), `1` (at least one `fail` finding, SSRF
block, or Chrome/probe error), `64` (invalid usage).

### `audit`

Umbrella command that runs Tier 0 `static` first and then Tier 1 `probe`,
automatically following detected wrapper `<iframe>` URLs when
`needs_tier1_wrapper_resolution` is flagged:

```sh
flutter_web_audit audit https://example.web.app
flutter_web_audit audit --json --warm --a11y-focus https://example.web.app
```

Options:

- `-u, --url`: Target URL (also accepted as a positional argument).
- `--json`: Emit combined compact machine-readable JSON report.
- `--[no-]content-hash`: Enforce strict `--web-content-hash` checks even when
  unhashed entrypoints are served (default: off).
- `--[no-]wasm`: Require a WebAssembly (`dart2wasm`) build target in
  `flutter_bootstrap.js` (default: on).
- `--warm`: Run 2-launch cold + warm disk-cache comparison in Tier 1 (default:
  off).
- `--a11y-focus`: Run WCAG 1.4.11 focus-ring contrast sampling in Tier 1
  (default: off).
- `--viewport`: Viewport `<width>x<height>` (default: `1440x900`).
- `--chrome-binary`: Explicit path to Chrome/Chromium executable.
- `--allow-private-ips`: Allow auditing loopback, private, and link-local IPs
  (default: off for SSRF protection).
- `--timeout`: Probe/request timeout in seconds (default: `25`).

Exit codes: `0` (no `fail` findings across Tier 0 + Tier 1), `1` (at least one
`fail` finding, SSRF block, or HTTP/Chrome error), `64` (invalid usage).

### `check`

Performs a live HTTP caching and asset-graph audit against a deployed Flutter
web URL (`--platform=[auto|firebase|generic]`, `--[no-]wasm`):

- Verifies root bootloaders (`index.html`, `flutter_bootstrap.js`) and unhashed
  manifests (`AssetManifest.bin.json`) revalidate (`F-01`, `F-02`, `F-07`) and
  support `304 Not Modified` conditional requests (`R-01`, `R-02`).
- Checks `_flutter.buildConfig` for WebAssembly (`dart2wasm` / `mainWasmPath`)
  targets (`W-01`, opt-out via `--no-wasm`).
- Audits hashed `.wasm`, `.mjs`, `.js`, and hashed manifest assets for
  `immutable` 1-year caching (`F-03`, `F-04`), MIME types (`M-01`
  `application/wasm`, `M-02` `text/javascript`), and compression (`C-01`,
  `C-02`).
- Probes synthetic missing hashed paths (`/main.dart.00000000.js`,
  `/main.dart.00000000.wasm`, `/assets/__cache_check_missing__.00000000.png`) to
  catch SPA HTML rewrite traps (`F-05`) and negative-cache `404` poisoning
  (`F-06`).

```sh
flutter_web_audit check https://example.web.app
```

### `fb-config`

Injects or updates the canonical 6-rule Firebase Hosting `Cache-Control` stack
(`max-age=0, must-revalidate` for root bootloaders, unhashed manifests, and
`404.html`; `public, max-age=31536000, immutable` for `flutter_build/**`, legacy
hashed entrypoints, and `assets/**`), tightens unguarded SPA catch-all rewrites,
and configures `hosting.predeploy` with
`flutter build web --wasm --web-content-hash`:

```sh
flutter_web_audit fb-config --file firebase.json
# Or for JS-only builds without WebAssembly:
flutter_web_audit fb-config --no-wasm --file firebase.json
```

## Empirical Content-Hash Check Harness (`tool/content_hash_check`)

The repository root includes the empirical content-hash simulator and CDP
harness under `tool/content_hash_check/` (with `tool/sample_app/` and
`tool/sample_pkg/`). Note that `tool/` is excluded from published `pub.dev`
tarballs via `.pubignore`.

```sh
# Run fast unit and in-process Wasm/JS dogfood tests from the repository root:
(cd tool/content_hash_check && dart test)

# Run live S15 dogfood against a Flutter SDK checkout:
CONTENT_HASH_FLUTTER_PHASE3=/path/to/flutter/bin/flutter \
  dart tool/content_hash_check/bin/content_hash_check.dart --only S15 --out /tmp/content_hash_s15
```
