Post-compile WasmGC binary instrumentor and interactive walk coverage profiler
for `dart2wasm` and Flutter Web applications.

`wasm_walk` rewrites compiled `.wasm` binaries _after_ Type Flow Analysis (TFA)
and Binaryen (`wasm-opt -O2`) have finished, eliminating the observer effect
where source- or kernel-level coverage probes keep dead types, polymorphic
dispatch tables, and branches alive.

## Architecture

1. **Zero-Index-Shift Multi-Memory Instrumentation (`wasm_walk instrument`)**:
   Deserializes WasmGC binaries via `wasm_builder`, records exact pre-probe byte
   sizes per defined function and structured control-flow block (`if`, `else`,
   `loop`, `br_table`, `try_table`), appends an exported linear memory (`__cov`,
   `1` byte per probe), splices `i32.store8` hit probes without shifting any
   function, table, global, or type indices, and joins `.wasm.map` source
   locations into `probe_manifest.json`.
2. **Interactive Epoch Walk Server (`wasm_walk serve`)**: Serves a `dart2wasm`
   or `flutter build web --wasm --no-strip-wasm` directory over HTTP with
   Cross-Origin Isolation (`COOP`/`COEP`) and injects a lightweight
   `WebAssembly.instantiate` / `instantiateStreaming` hook (`window.__wasmWalk`)
   supporting live `snapshot(label)`, `reset()`, and `diff(from, to)` epochs
   across main and deferred `.part.wasm` modules.
3. **Dart DevTools App Size Treemap Export (`wasm_walk report`)**: Joins
   captured epoch bitmaps against `probe_manifest.json` to rank zero-hit
   functions and blocks by exact `.wasm` byte cost and emits
   `package:vm_snapshot_analysis` treemap JSON files (`total_wasm.json`,
   `hit_wasm.json`, `unhit_wasm.json`) directly loadable in Dart DevTools' App
   Size Analysis and Diff tabs.
4. **Post-TFA Retainer & Minimal Cut-Set Analysis (`wasm_walk retainers`)**:
   Parses `dart2wasm` post-TFA Kernel dumps (`--dump-kernel-after-tfa`) into an
   AND-OR retainer graph (`Alloc(C) AND Selector(.foo) -> C.foo`), joins
   `probe_manifest.json` and `__cov` hit bitmaps with transparent `JoinStats`,
   ranks `k = 1` single-cut blockers, searches bounded `k <= max-k` minimal
   cut-sets with retention witness chains, and runs exact counterfactual `--cut`
   simulations.

## Install

```sh
dart install 'wasm_walk@{git: {url: https://github.com/kevmoo/flutter_web_tools, path: pkgs/wasm_walk}}'
```

## Usage

```bash
# 1. Build a Flutter Web or standalone dart2wasm app with symbols & source maps
flutter build web --wasm --source-maps --no-strip-wasm

# 2. Instrument the compiled .wasm binary post-TFA / post-Binaryen
dart run wasm_walk instrument \
  --input build/web/main.dart.wasm \
  --output build/web_walk/main.dart.wasm \
  --manifest build/web_walk/probe_manifest.json

# 3. Walk the app interactively or collect epoch snapshots over HTTP
dart run wasm_walk serve --dir build/web_walk --port 8080

# 4. Generate ranked zero-hit reports & DevTools App Size treemap JSONs
#    (repeat --snapshot to union multiple reset-separated walk epochs)
dart run wasm_walk report \
  --manifest build/web_walk/probe_manifest.json \
  --snapshot boot.bin \
  --snapshot interaction.bin \
  --out-dir build/web_walk/treemaps
```

### Post-TFA Retainer & Cut-Set Analysis

Capture a post-TFA Kernel text dump from `dart2wasm` (standalone Dart CLI):

```bash
dart compile wasm --phases=cfe,tfa \
  --extra-compiler-option=--dump-kernel-after-tfa=after_tfa.txt \
  -o /tmp/app_tfa.dill \
  lib/main.dart
```

> [!NOTE]
>
> For Flutter Web apps, invoke
> `$FLUTTER_ROOT/bin/cache/dart-sdk/bin/dart compile wasm --phases=cfe,tfa` with
> the Flutter Web `dart2wasm_platform.dill` and
> `.dart_tool/flutter_build/<hash>/main.dart` so `dart2js` does not reject
> `--extra-compiler-option`.

Then query single-cut blockers, multi-root cut-sets, and counterfactuals:

```bash
# Overview: join coverage onto the retainer graph and rank k=1 cold blockers
# (omit --manifest for unweighted structural analysis; add --cold-only to avoid
# cutting runtime-hit nodes; add --raw-chains to show uncollapsed linear chains)
dart run wasm_walk retainers \
  --kernel after_tfa.txt \
  --manifest build/web_walk/probe_manifest.json \
  --hits boot.bin \
  --hits interaction.bin \
  --cold-only

# Minimal cut-sets (stops once minimum cardinality k_min finishes; raise
# --extra-depth or --max-time to explore deeper cuts) + AND-OR witness chains
dart run wasm_walk retainers \
  --kernel after_tfa.txt \
  --manifest build/web_walk/probe_manifest.json \
  --hits boot.bin \
  --target package:material_color_utilities \
  --policy boundary \
  --cold-only \
  --max-k 5 \
  --extra-depth 0 \
  --max-time 15

# Counterfactual what-if: remove edge ID(s) or package-qualified <pkg>:<from>-><to>
dart run wasm_walk retainers \
  --kernel after_tfa.txt \
  --manifest build/web_walk/probe_manifest.json \
  --hits boot.bin \
  --cut "material_ui:Theme.of->CupertinoBasedMaterialThemeData" \
  --target package:material_color_utilities \
  --json
```
