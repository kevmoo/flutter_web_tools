## 0.0.2-wip

- Fall back to `GET` probes when `HEAD` returns `405`/`501` in Tier 0 `static`
  audits for source maps (`SM-01`) and local `canvaskit/` binaries (including
  `canvaskit/chromium/canvaskit.wasm`), gate `SZ-02` on self-hosted runtimes,
  flag uncompressed non-WOFF/WOFF2 fonts (`FN-02`) while raising the font probe
  limit to 32, and add `SZ-04` (`largeMainJsPayload`) for large `main.dart.js`
  bundles.
- Add a four-level HTTP caching header posture (`CachingPosture`: `optimal`,
  `optimizable`, `suboptimal`, `broken`) and `CachingHeaderGrader` to Tier 0
  `static` and `audit` reports, collapsing host-locked GitHub Pages
  `max-age=600` TTLs into a single `CH-HOST-01` platform finding.
- Add the `probe` Tier 1 Chrome CDP command (`flutter_web_audit probe`,
  supporting `--json`, `--warm`, `--a11y-focus`, `--viewport`,
  `--chrome-binary`, `--allow-private-ips`, and `--timeout`) for live cold/warm
  boot timing, guarded renderer fingerprinting with SwiftShader tagging,
  accessibility/AX-tree and off-screen IME checks, keyboard-trap and
  `silentReparentBlur` detection, and optional WCAG 1.4.11 canvas focus-ring
  contrast sampling.
- Add the `audit` umbrella command (`flutter_web_audit audit`) chaining Tier 0
  `static` and Tier 1 `probe` with automatic wrapper `<iframe>` follow-through.
- Export shared `ChromeCdpSession` and `resolveChromeBinary` APIs backed by
  `webkit_inspection_protocol` and migrate `tool/content_hash_check` onto the
  shared CDP runner.
- Add the `static` Tier 0 audit command (`flutter_web_audit static`, supporting
  `--json`, `--[no-]content-hash`, `--allow-private-ips`, `--[no-]wasm`, and
  `--timeout`) with SSRF-protected HTTP fetching, Brotli wire-size measurement,
  HTML wrapper/iframe/Rocket Loader detection, pure-Dart WasmGC binary
  inspection (unstripped `name` section, `sourceMappingURL` checks, embedded
  base64 fonts, inline SVG paths, and eager grammar clusters),
  `FontManifest.json` auditing, and owner-split (`app` vs. `platform`) reports.
- Add the reusable `skills/flutter-web-audit/SKILL.md` agent skill documenting
  the cheap-first 4-tier Flutter Web/Wasm audit funnel (`static`, `probe`, and
  `audit`).
- Rename package from `flutter_web_cache_check` to `flutter_web_audit` (adding
  the `flutter_web_audit` executable) and move the empirical harness from
  `tool/redteam_harness` to `tool/content_hash_check`.
- Fail `F-08` in `UrlChecker` when a stale `precache_manifest.json` lingers on
  an unhashed deployment or lists `main.dart.*` entrypoints not referenced by
  `flutter_bootstrap.js` (`flutter/flutter#196452`).
- Add `precache_manifest.json` probing (`F-07` revalidation + `F-08`
  content-hash / `urlHashed` consistency check) in `UrlChecker`, and add
  `BuildOptions(sourceMaps: true)` (`--source-maps`) + `sourceMappingURL`
  resolution checks to `S12` (`PrecacheManifestScenario`) in
  `tool/redteam_harness` (`flutter/flutter#193601`).
- Add `--backend=firebase-emulator` support in `tool/redteam_harness`
  (`HostingServer(useFirebaseEmulator: true)`) and recognize local Firebase
  `superstatic` emulator signatures (`127.0.0.1` / `localhost` 404 header
  middleware order, unquoted MD5 ETags, and uncompressed local responses) in
  `UrlChecker` (`E-01`, `E-02`, `E-03`).
- Add first-class WebAssembly (`dart2wasm`) target detection (`W-01`,
  `--[no-]wasm`) in `UrlChecker` and `check` CLI.
- Probe synthetic missing `.wasm` hashed entrypoints
  (`/main.dart.00000000.wasm`) for SPA HTML rewrite traps (`F-05`) and
  negative-cache `404` poisoning (`F-06`) (`W-02`).
- Add `FirebaseConfig.applyUpdates` and `--[no-]wasm` support to `fb-config`
  (`W-03`), defaulting `hosting.predeploy` to
  `flutter build web --wasm --web-content-hash` and preserving `--wasm` when
  upgrading existing predeploy hooks.
- Consolidate the `flutter_web_cache_redteam` simulator and empirical test
  harness into `tool/redteam_harness`, deriving `HostingServer.firebaseRules`
  directly from `FirebaseConfig.defaultHeaders` (`M-01`, `M-02`, `M-03`).
- Segment live URL checks into General HTTP/Flutter Web invariants
  (`G-01`–`G-08`) and a Firebase Hosting adapter (`FB-01`–`FB-02`,
  `--platform=[auto|firebase|generic]`).
- Fix false-pass substring checks in `CacheDirectives` (`max-age=3600` and
  `must-revalidate`), enforce `.wasm` (`application/wasm`) and `.mjs`/`.js` MIME
  types, validate `br`/`gzip` compression + `Vary: Accept-Encoding`, and probe
  SPA catch-all rewrite poisoning (`F-05`) and 404 negative caching (`F-06`).
- Update `fb-config` to emit the 5-rule `last-match-wins` `firebase.json` header
  stack (`max-age=0, must-revalidate` base + `404.html` guard + `assets/**`
  immutable with unhashed manifest override) and tighten unguarded `"**"` SPA
  rewrites to `!(/assets/**|/canvaskit/**|/icons/**|/main.dart.*)`.

## 0.0.1

- Initial version.
