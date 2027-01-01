// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright
//       notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//     * Neither the name of Google LLC nor the names of its contributors may
//       be used to endorse or promote products derived from this software
//       without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:test/test.dart';
import 'package:wasm_walk/src/kernel_retainer_parser.dart' show programRootKey;
import 'package:wasm_walk/wasm_walk.dart';

/// Post-TFA Kernel text dump fixture modelling:
/// - Hot path: `main -> runApp -> App.build`
/// - Single-cut cold path: `App.build -> Theme.of -> CupertinoTheme.new ->
///   ColorScheme.fromSeed -> HctSolver.solve`
/// - Two-root cold cluster: `App.build` and `TextField.build` both retain
///   `ColdUtil.format`
/// - Virtual AND-OR dispatch: `Alloc(ColdWidget) AND Selector(.render)` retains
///   `ColdWidget.render`
/// - Entry-point pragma member: `exportedHook` retained directly by root
const String _sampleKernelDump = '''
main = app::main;
library from "package:my_app/main.dart" as app {

  class App extends core::Object {
    synthetic constructor •() → app::App
      : super core::Object::•()
      ;
    method build() → void {
      [@vm.direct-call.metadata=library package:material_ui/theme.dart::Theme.of] mat::Theme::of();
      [@vm.direct-call.metadata=library package:my_app/main.dart::App.hotHelper] this.{app::App::hotHelper}(){() → void};
      [@vm.direct-call.metadata=library package:cold_pkg/util.dart::ColdUtil.format] cold::ColdUtil::format();
      [@vm.direct-call.metadata=library package:my_app/main.dart::TextField.build] new app::TextField::•().{app::TextField::build}(){() → void};
      final app::ColdWidget w = new app::ColdWidget::•();
      [@vm.call-site-attributes.metadata=receiverType:package:my_app/main.dart::ColdWidget] w.{app::ColdWidget::render}(){() → void};
    }
    method hotHelper() → void {}
  }
  class TextField extends core::Object {
    synthetic constructor •() → app::TextField
      : super core::Object::•()
      ;
    method build() → void {
      [@vm.direct-call.metadata=library package:cold_pkg/util.dart::ColdUtil.format] cold::ColdUtil::format();
    }
  }
  class ColdWidget extends core::Object {
    synthetic constructor •() → app::ColdWidget
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:7]
    method render() → void {}
  }
  static method main() → void {
    [@vm.direct-call.metadata=library package:flutter/widgets.dart::runApp] flu::runApp(new app::App::•());
  }
  @#C3
  static method exportedHook() → void {}
}
library from "package:flutter/widgets.dart" as flu {

  static method runApp(app::App widget) → void {
    [@vm.direct-call.metadata=library package:my_app/main.dart::App.build] widget.{app::App::build}(){() → void};
  }
}
library from "package:material_ui/theme.dart" as mat {

  class Theme extends core::Object {
    static method of() → void {
      new mat::CupertinoTheme::•();
    }
  }
  class CupertinoTheme extends core::Object {
    constructor •() → mat::CupertinoTheme
      : super core::Object::•() {
      [@vm.direct-call.metadata=library package:material_ui/theme.dart::ColorScheme.fromSeed] mat::ColorScheme::fromSeed();
    }
  }
  class ColorScheme extends core::Object {
    static method fromSeed() → void {
      [@vm.direct-call.metadata=library package:mcu/hct.dart::HctSolver.solve] mcu::HctSolver::solve();
    }
  }
}
library from "package:mcu/hct.dart" as mcu {

  class HctSolver extends core::Object {
    static method solve() → void {}
  }
}
library from "package:cold_pkg/util.dart" as cold {

  class ColdUtil extends core::Object {
    static method format() → void {}
  }
}
library dart.core from "dart:core" as core {

  class Object {
    synthetic constructor •() → core::Object
      ;
  }
  class pragma extends core::Object {
    final field core::String name;
    const constructor •(core::String name) → core::pragma
      : core::pragma::name = name, super core::Object::•()
      ;
  }
}
constants  {
  #C1 = "wasm:export"
  #C2 = null
  #C3 = core::pragma {name:#C1, options:#C2}
}
''';

ProbeManifest _buildSampleManifest() {
  final probes = <ProbeRecord>[];
  var id = 0;
  var ord = 0;

  void addFn({
    required String symbol,
    required int bytes,
    String? fileUri,
    String? sourceSymbolName,
    int? secondBlockBytes,
  }) {
    final entryId = id++;
    final fnOrd = ord++;
    probes.add(
      ProbeRecord(
        id: entryId,
        wasmFunctionIndex: fnOrd + 1,
        definedFunctionOrdinal: fnOrd,
        parentFunctionProbeId: entryId,
        kind: ProbeKind.functionEntry,
        symbolName: symbol,
        fileUri: fileUri,
        line: 10,
        sourceSymbolName: sourceSymbolName,
        uninstrumentedBytes: bytes,
      ),
    );
    if (secondBlockBytes != null) {
      probes.add(
        ProbeRecord(
          id: id++,
          wasmFunctionIndex: fnOrd + 1,
          definedFunctionOrdinal: fnOrd,
          parentFunctionProbeId: entryId,
          kind: ProbeKind.ifElse,
          symbolName: symbol,
          fileUri: fileUri,
          line: 14,
          sourceSymbolName: sourceSymbolName,
          uninstrumentedBytes: secondBlockBytes,
        ),
      );
    }
  }

  // Hot functions (hit in boot bitmap)
  addFn(
    symbol: 'main',
    bytes: 100,
    fileUri: 'file:///workspace/my_app/lib/main.dart',
  );
  addFn(
    symbol: 'runApp',
    bytes: 120,
    fileUri: 'file:///sdk/packages/flutter/lib/widgets.dart',
  );
  addFn(
    symbol: 'App.build',
    bytes: 200,
    secondBlockBytes: 50,
    fileUri: 'package:my_app/main.dart',
  );
  addFn(
    symbol: 'App.hotHelper',
    bytes: 80,
    fileUri: 'package:my_app/main.dart',
  );
  addFn(
    symbol: 'Theme.of',
    bytes: 90,
    fileUri:
        'file:///pub-cache/hosted/pub.dev/material_ui-1.0.0/lib/theme.dart',
  );

  // Cold functions (0-hit in boot bitmap; some hit in epoch 2)
  addFn(
    symbol: 'new CupertinoTheme (initializer)',
    bytes: 300,
    fileUri:
        'file:///pub-cache/hosted/pub.dev/material_ui-1.0.0/lib/theme.dart',
  );
  addFn(
    symbol: 'ColorScheme.fromSeed (checked entry)',
    bytes: 400,
    fileUri:
        'file:///pub-cache/hosted/pub.dev/material_ui-1.0.0/lib/theme.dart',
  );
  addFn(
    symbol: 'ColorScheme.fromSeed inner',
    bytes: 250,
    fileUri:
        'file:///pub-cache/hosted/pub.dev/material_ui-1.0.0/lib/theme.dart',
  );
  addFn(
    symbol: 'HctSolver.solve_16744',
    bytes: 1500,
    fileUri: 'file:///pub-cache/hosted/pub.dev/mcu-0.11.1/lib/hct.dart',
  );
  addFn(
    symbol: 'ColdUtil.format',
    bytes: 900,
    fileUri: 'package:cold_pkg/util.dart',
  );
  addFn(
    symbol: 'ColdWidget.render (body)',
    bytes: 600,
    fileUri: 'package:my_app/main.dart',
  );
  addFn(
    symbol: 'exportedHook',
    bytes: 110,
    fileUri: 'package:my_app/main.dart',
  );
  // Synthetic runtime stub (unmatched, transparently accounted)
  addFn(symbol: '<obj> is String', bytes: 45);

  final totalBytes = probes.fold<int>(
    0,
    (sum, pr) => sum + pr.uninstrumentedBytes,
  );
  return ProbeManifest(
    moduleName: 'sample.wasm',
    coverageExportName: '__cov',
    coverageMemoryIndex: 1,
    coveragePages: 1,
    originalWasmBytes: totalBytes + 200,
    instrumentedWasmBytes: totalBytes + 400,
    uninstrumentedCodeBytes: totalBytes,
    probes: probes,
  );
}

Uint8List _buildBootBitmap(ProbeManifest manifest) {
  final bitmap = Uint8List(manifest.probes.length);
  const hotSymbols = {
    'main',
    'runApp',
    'App.build',
    'App.hotHelper',
    'Theme.of',
  };
  for (final probe in manifest.probes) {
    if (hotSymbols.contains(probe.symbolName) &&
        probe.kind == ProbeKind.functionEntry) {
      bitmap[probe.id] = 1;
    }
  }
  return bitmap;
}

Uint8List _buildInteractionBitmap(ProbeManifest manifest) {
  final bitmap = Uint8List(manifest.probes.length);
  for (final probe in manifest.probes) {
    if (probe.symbolName == 'App.build' && probe.kind == ProbeKind.ifElse) {
      bitmap[probe.id] = 1;
    }
  }
  return bitmap;
}

void main() {
  group('joinProbeManifestWithRetainerGraph', () {
    test('matches exact, normalized, suffix-disambiguated, closure-wrapper, '
        'part-file, and SDK symbols while conserving all bytes', () {
      final builder = RetainerGraphBuilder();
      final rootId = builder.addNode(
        kind: RetainerNodeKind.root,
        key: programRootKey,
      );
      final exactId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:app/main.dart::main',
        libraryUri: 'package:app/main.dart',
        memberName: 'main',
      );
      final ctorId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:material_ui/theme.dart::ThemeData.new',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'ThemeData',
        memberName: 'new',
      );
      final setterId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:material_ui/theme.dart::ThemeData._flag=',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'ThemeData',
        memberName: '_flag=',
      );
      final painterId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:material_ui/check.dart::_CheckboxPainter.paint',
        libraryUri: 'package:material_ui/check.dart',
        className: '_CheckboxPainter',
        memberName: 'paint',
      );
      final futureId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'dart:async::_Future._asyncComplete',
        libraryUri: 'dart:async',
        className: '_Future',
        memberName: '_asyncComplete',
      );
      final partFnId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:my_pkg/barrel.dart::Helper.run',
        libraryUri: 'package:my_pkg/barrel.dart',
        className: 'Helper',
        memberName: 'run',
      );
      builder.addEdge(
        from: rootId,
        to: exactId,
        kind: RetainerEdgeKind.entryPoint,
      );

      final graph = builder.build();
      final memberFileUris = <int, String>{
        partFnId: 'file:///work/_my_pkg_wt/lib/src/helper_part.dart',
        futureId: 'org-dartlang-sdk:///dart-sdk/lib/async/future_impl.dart',
      };

      const manifest = ProbeManifest(
        moduleName: 'join_test.wasm',
        coverageExportName: '__cov',
        coverageMemoryIndex: 0,
        coveragePages: 1,
        originalWasmBytes: 2000,
        instrumentedWasmBytes: 2200,
        uninstrumentedCodeBytes: 1210,
        probes: [
          // Exact match
          ProbeRecord(
            id: 0,
            wasmFunctionIndex: 1,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.functionEntry,
            symbolName: 'main',
            fileUri: 'package:app/main.dart',
            uninstrumentedBytes: 100,
          ),
          // Bare class name constructor + pub-cache file:// URI
          ProbeRecord(
            id: 1,
            wasmFunctionIndex: 2,
            definedFunctionOrdinal: 1,
            parentFunctionProbeId: 1,
            kind: ProbeKind.functionEntry,
            symbolName: 'ThemeData',
            fileUri:
                'file:///home/.pub-cache/hosted/pub.dev/material_ui-2.1.0/lib/theme.dart',
            uninstrumentedBytes: 150,
          ),
          // Second Wasm entry for the same constructor -> must accumulate!
          ProbeRecord(
            id: 2,
            wasmFunctionIndex: 3,
            definedFunctionOrdinal: 2,
            parentFunctionProbeId: 2,
            kind: ProbeKind.functionEntry,
            symbolName: 'new ThemeData (constructor body)',
            fileUri:
                'file:///home/.pub-cache/hosted/pub.dev/material_ui-2.1.0/lib/theme.dart',
            uninstrumentedBytes: 200,
          ),
          // Implicit setter
          ProbeRecord(
            id: 3,
            wasmFunctionIndex: 4,
            definedFunctionOrdinal: 3,
            parentFunctionProbeId: 3,
            kind: ProbeKind.functionEntry,
            symbolName: 'ThemeData._flag= implicit setter',
            fileUri: 'package:material_ui/theme.dart',
            uninstrumentedBytes: 70,
          ),
          // Binaryen numeric disambiguation suffix + closure + inner
          ProbeRecord(
            id: 4,
            wasmFunctionIndex: 5,
            definedFunctionOrdinal: 4,
            parentFunctionProbeId: 4,
            kind: ProbeKind.functionEntry,
            symbolName: '_CheckboxPainter.paint_16744',
            fileUri: 'package:material_ui/check.dart',
            uninstrumentedBytes: 180,
          ),
          ProbeRecord(
            id: 5,
            wasmFunctionIndex: 6,
            definedFunctionOrdinal: 5,
            parentFunctionProbeId: 5,
            kind: ProbeKind.functionEntry,
            symbolName:
                '_CheckboxPainter.paint closure draw at package:material_ui/check.dart:20:5 inner',
            fileUri: 'package:material_ui/check.dart',
            uninstrumentedBytes: 90,
          ),
          // Closure wrapper recovered via probe sourceSymbolName (ignoring
          // inlined `_isSubtype` probe from a different SDK file)
          ProbeRecord(
            id: 6,
            wasmFunctionIndex: 7,
            definedFunctionOrdinal: 6,
            parentFunctionProbeId: 6,
            kind: ProbeKind.functionEntry,
            symbolName:
                'closure wrapper at org-dartlang-sdk:///dart-sdk/lib/async/future_impl.dart:80:5 trampoline',
            fileUri:
                'org-dartlang-sdk:///dart-sdk/lib/_internal/wasm/common/type.dart',
            sourceSymbolName: '_isSubtype',
            uninstrumentedBytes: 40,
          ),
          ProbeRecord(
            id: 7,
            wasmFunctionIndex: 7,
            definedFunctionOrdinal: 6,
            parentFunctionProbeId: 6,
            kind: ProbeKind.continuation,
            symbolName:
                'closure wrapper at org-dartlang-sdk:///dart-sdk/lib/async/future_impl.dart:80:5 trampoline',
            fileUri: 'org-dartlang-sdk:///dart-sdk/lib/async/future_impl.dart',
            sourceSymbolName: '_asyncComplete',
            uninstrumentedBytes: 80,
          ),
          // Part file matched via memberFileUris
          ProbeRecord(
            id: 8,
            wasmFunctionIndex: 8,
            definedFunctionOrdinal: 7,
            parentFunctionProbeId: 8,
            kind: ProbeKind.functionEntry,
            symbolName: 'Helper.run tear-off trampoline',
            fileUri: 'file:///work/_my_pkg_wt/lib/src/helper_part.dart',
            uninstrumentedBytes: 110,
          ),
          // Unmatched runtime stub + unmatched Dart symbol
          ProbeRecord(
            id: 9,
            wasmFunctionIndex: 9,
            definedFunctionOrdinal: 8,
            parentFunctionProbeId: 9,
            kind: ProbeKind.functionEntry,
            symbolName: 'Dynamic dispatcher for MethodCallShape(call pos:1)',
            uninstrumentedBytes: 65,
          ),
          ProbeRecord(
            id: 10,
            wasmFunctionIndex: 10,
            definedFunctionOrdinal: 9,
            parentFunctionProbeId: 10,
            kind: ProbeKind.functionEntry,
            symbolName: 'GhostClass.vanished',
            fileUri: 'package:other/ghost.dart',
            uninstrumentedBytes: 125,
          ),
        ],
      );

      // Hit only `main` (probe 0).
      final bitmap = Uint8List(11)..[0] = 1;
      final result = joinProbeManifestWithRetainerGraph(
        graph,
        manifest,
        hitBitmaps: [bitmap],
        memberFileUris: memberFileUris,
      );

      final stats = result.stats;
      expect(stats.totalFunctions, 10);
      expect(stats.matchedFunctions, 8);
      expect(stats.unmatchedFunctions, 2);
      expect(stats.exactMatches, 1);
      expect(stats.normalizedMatches, greaterThanOrEqualTo(5));
      expect(stats.matchRate, closeTo(0.8, 1e-9));

      // Exact byte conservation invariant.
      expect(
        stats.matchedTotalBytes + stats.unmatchedTotalBytes,
        stats.totalBytes,
      );
      expect(
        stats.matchedUnhitBytes + stats.unmatchedUnhitBytes,
        stats.totalUnhitBytes,
      );
      expect(result.graph.totalBytes, stats.matchedTotalBytes);
      expect(result.graph.totalUnhitBytes, stats.matchedUnhitBytes);

      // Multi-entry accumulation checks.
      expect(result.graph.nodes[exactId].totalBytes, 100);
      expect(result.graph.nodes[exactId].unhitBytes, 0);
      expect(result.graph.nodes[ctorId].totalBytes, 350);
      expect(result.graph.nodes[ctorId].unhitBytes, 350);
      expect(result.graph.nodes[setterId].unhitBytes, 70);
      expect(result.graph.nodes[painterId].unhitBytes, 270);
      expect(result.graph.nodes[futureId].unhitBytes, 120);
      expect(result.graph.nodes[partFnId].unhitBytes, 110);

      // Unmatched categorization is transparent.
      expect(stats.unmatchedUnhitBytesByCategory['dynamic_dispatcher'], 65);
      expect(stats.unmatchedUnhitBytesByCategory['unmatched_dart'], 125);
      expect(stats.topUnmatched.first.symbolName, 'GhostClass.vanished');
      expect(stats.formatSummary(), contains('Join coverage:'));
      expect(stats.toJson()['unmatchedUnhitBytes'], 190);
    });

    test('treats all bytes as unhit when hitBitmaps is omitted and unions '
        'multiple bitmaps when provided', () {
      final parsed = parseKernelRetainerDump(_sampleKernelDump);
      final manifest = _buildSampleManifest();

      final staticJoin = joinProbeManifestWithRetainerGraph(
        parsed.graph,
        manifest,
      );
      expect(staticJoin.stats.totalUnhitBytes, staticJoin.stats.totalBytes);
      expect(
        staticJoin.stats.matchedUnhitBytes,
        staticJoin.stats.matchedTotalBytes,
      );

      final boot = _buildBootBitmap(manifest);
      final interaction = _buildInteractionBitmap(manifest);
      final bootOnly = joinProbeManifestWithRetainerGraph(
        parsed.graph,
        manifest,
        hitBitmaps: [boot],
      );
      final merged = joinProbeManifestWithRetainerGraph(
        parsed.graph,
        manifest,
        hitBitmaps: [boot, interaction],
      );
      // `App.build` if_else block (50 B) became hit in epoch 2.
      expect(
        bootOnly.stats.matchedUnhitBytes - merged.stats.matchedUnhitBytes,
        50,
      );
    });
  });

  group('wasm_walk retainers CLI', () {
    late Directory tempDir;
    late String kernelPath;
    late String manifestPath;
    late String bootBinPath;
    late String interactionBinPath;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('wasm_walk_retainers_cli_');
      kernelPath = p.join(tempDir.path, 'after_tfa.txt');
      manifestPath = p.join(tempDir.path, 'probe_manifest.json');
      bootBinPath = p.join(tempDir.path, 'boot.bin');
      interactionBinPath = p.join(tempDir.path, 'interaction.bin');

      final manifest = _buildSampleManifest();
      File(kernelPath).writeAsStringSync(_sampleKernelDump);
      File(manifestPath).writeAsStringSync(manifest.encodeJson());
      File(bootBinPath).writeAsBytesSync(_buildBootBitmap(manifest));
      File(
        interactionBinPath,
      ).writeAsBytesSync(_buildInteractionBitmap(manifest));
    });

    tearDown(() => tempDir.deleteSync(recursive: true));

    test('overview mode supports weighted (--manifest + repeatable --hits), '
        '--cold-only, unweighted structural mode, and --json', () async {
      final out = StringBuffer();
      final err = StringBuffer();

      // 1. Weighted overview text mode with repeatable --hits + --cold-only.
      final code = await runWasmWalkCli(
        [
          'retainers',
          '--kernel',
          kernelPath,
          '--manifest',
          manifestPath,
          '--hits',
          bootBinPath,
          '--hits',
          interactionBinPath,
          '--cold-only',
          '--top',
          '10',
        ],
        out: out,
        err: err,
      );
      expect(code, 0, reason: err.toString());
      final text = out.toString();
      expect(text, contains('Join coverage:'));
      expect(text, contains('Top single-cut blockers'));
      expect(text, contains('0 B hit'));
      expect(text, contains('Theme.of'));
      expect(text, contains('Top cold packages:'));
      expect(text, contains('package:mcu'));

      // 2. Weighted overview JSON mode.
      out.clear();
      expect(
        await runWasmWalkCli(
          [
            'retainers',
            '--kernel',
            kernelPath,
            '--manifest',
            manifestPath,
            '--hits',
            bootBinPath,
            '--hits',
            interactionBinPath,
            '--cold-only',
            '--json',
          ],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      final json = jsonDecode(out.toString()) as Map<String, Object?>;
      expect(json['mode'], 'overview');
      expect(json['weighted'], isTrue);
      final join = json['join']! as Map<String, Object?>;
      expect(join['unmatchedFunctions'], 1);
      expect(join['matchedUnhitBytes'] as int, greaterThan(0));
      final singleCuts = (json['singleCuts']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(singleCuts, isNotEmpty);
      for (final cut in singleCuts) {
        expect(cut['freedTotalBytes'], cut['freedUnhitBytes']);
      }
      // Top cold-only single cut should unlock Theme->CupertinoTheme->MCU
      // (`300 + 650 + 1500 = 2450 B` unhit).
      expect(singleCuts.first['freedUnhitBytes'], 2450);

      // 3. Unweighted structural mode (no --manifest).
      out.clear();
      expect(
        await runWasmWalkCli(
          ['retainers', '--kernel', kernelPath, '--json'],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      final structural = jsonDecode(out.toString()) as Map<String, Object?>;
      expect(structural['mode'], 'overview');
      expect(structural['weighted'], isFalse);
      expect(structural.containsKey('join'), isFalse);
      expect(structural['singleCuts']! as List<Object?>, isNotEmpty);
    });

    test(
      '--target mode finds k=1 cold-only cuts, k=2 multi-root cuts, AND-OR '
      'virtual dispatch cuts, witnesses, and absent/uncuttable states',
      () async {
        final out = StringBuffer();
        final err = StringBuffer();

        // 1. Single-cut target with --cold-only -> finds Theme.of ->
        // CupertinoTheme.new without proposing main -> runApp.
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--manifest',
              manifestPath,
              '--hits',
              bootBinPath,
              '--target',
              'package:mcu',
              '--cold-only',
              '--max-k',
              '3',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final mcuJson = jsonDecode(out.toString()) as Map<String, Object?>;
        expect(mcuJson['mode'], 'target');
        final mcuSearch = mcuJson['search']! as Map<String, Object?>;
        final mcuCuts = (mcuSearch['cutSets']! as List<Object?>)
            .cast<Map<String, Object?>>();
        expect(mcuCuts, isNotEmpty);
        expect(mcuCuts.first['cutSize'], 1);
        expect(mcuCuts.first['freedUnhitBytes'], 2450);
        expect(mcuJson['witnesses']! as List<Object?>, isNotEmpty);

        // 2. Two-root cold cluster (`ColdUtil.format` retained by both
        // `App.build` and `TextField.build`) under `--policy cross-package`.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--manifest',
              manifestPath,
              '--hits',
              bootBinPath,
              '--target',
              'package:cold_pkg',
              '--policy',
              'cross-package',
              '--cold-only',
              '--max-k',
              '3',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final coldJson = jsonDecode(out.toString()) as Map<String, Object?>;
        final coldCuts =
            ((coldJson['search']! as Map<String, Object?>)['cutSets']!
                    as List<Object?>)
                .cast<Map<String, Object?>>();
        expect(coldCuts, isNotEmpty);
        expect(
          coldCuts.any(
            (c) => c['cutSize'] == 2 && (c['freedUnhitBytes'] as int) >= 900,
          ),
          isTrue,
        );

        // 3. Virtual AND-OR target (`ColdWidget.render`): cutting either
        // `Alloc(ColdWidget)` OR `Selector(.render)` disconnects it in k=1.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--manifest',
              manifestPath,
              '--hits',
              bootBinPath,
              '--target',
              'ColdWidget.render',
              '--cold-only',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final andJson = jsonDecode(out.toString()) as Map<String, Object?>;
        final andCuts =
            ((andJson['search']! as Map<String, Object?>)['cutSets']!
                    as List<Object?>)
                .cast<Map<String, Object?>>();
        final cutKinds = {
          for (final cut in andCuts)
            for (final edge
                in (cut['cutEdges']! as List<Object?>)
                    .cast<Map<String, Object?>>())
              edge['kind'] as String,
        };
        expect(cutKinds, containsAll(['allocation', 'selector_call']));

        // 4. Absent target exits cleanly with alreadyUnreachable = true.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--target',
              'package:nonexistent',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final absentJson = jsonDecode(out.toString()) as Map<String, Object?>;
        expect(
          (absentJson['targetStats']!
              as Map<String, Object?>)['matchedNodeCount'],
          0,
        );
        expect(
          (absentJson['search']! as Map<String, Object?>)['alreadyUnreachable'],
          isTrue,
        );

        // 5. Entry-point target (`exportedHook`) is uncuttable under boundary.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--target',
              'exportedHook',
              '--policy',
              'boundary',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        expect(out.toString(), contains('uncuttable'));
      },
    );

    test('--cut mode simulates counterfactual removals by arrow spec and edge '
        'IDs with optional --target disconnect verification', () async {
      final out = StringBuffer();
      final err = StringBuffer();

      // 1. Cut via `<from>-><to>` arrow spec + `--target package:mcu`.
      expect(
        await runWasmWalkCli(
          [
            'retainers',
            '--kernel',
            kernelPath,
            '--manifest',
            manifestPath,
            '--hits',
            bootBinPath,
            '--cut',
            'Theme.of->CupertinoTheme.new',
            '--target',
            'package:mcu',
            '--json',
          ],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      final cutJson = jsonDecode(out.toString()) as Map<String, Object?>;
      expect(cutJson['mode'], 'cut');
      final cf = cutJson['counterfactual']! as Map<String, Object?>;
      expect(cf['freedUnhitBytes'], 2450);
      expect(cf['freedTotalBytes'], 2450);
      final targetCheck = cutJson['targetCheck']! as Map<String, Object?>;
      expect(targetCheck['fullyDisconnected'], isTrue);
      expect(targetCheck['reachableAfter'], 0);

      // 2. Cut via numeric edge IDs extracted from the first run, text mode.
      final cutEdgeIds = (cf['cutEdgeIds']! as List<Object?>).cast<int>();
      out.clear();
      expect(
        await runWasmWalkCli(
          [
            'retainers',
            '--kernel',
            kernelPath,
            '--manifest',
            manifestPath,
            '--hits',
            bootBinPath,
            '--cut',
            cutEdgeIds.join(','),
            '--target',
            'package:mcu',
          ],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      final cutText = out.toString();
      expect(cutText, contains('Counterfactual cut'));
      expect(cutText, contains('frees 2450 B unhit'));
      expect(cutText, contains('Freed by package:'));
      expect(cutText, contains('package:mcu'));
      expect(cutText, contains('HctSolver.solve'));
    });

    test(
      'validates CLI arguments with prescriptive POSIX exit codes',
      () async {
        final out = StringBuffer();
        final err = StringBuffer();

        // Missing kernel file -> 66 (noInput)
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', '/nonexistent/after_tfa.txt'],
            out: out,
            err: err,
          ),
          66,
        );

        // --hits without --manifest -> 64 (usage)
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', kernelPath, '--hits', bootBinPath],
            out: out,
            err: err,
          ),
          64,
        );
        expect(err.toString(), contains('--hits requires --manifest'));

        // --cold-only without --hits -> 64 (usage)
        err.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              kernelPath,
              '--manifest',
              manifestPath,
              '--cold-only',
            ],
            out: out,
            err: err,
          ),
          64,
        );
        expect(
          err.toString(),
          contains('--cold-only requires both --manifest and --hits'),
        );

        // Invalid --max-k -> 64
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', kernelPath, '--max-k', '0'],
            out: out,
            err: err,
          ),
          64,
        );

        // Unmatched --cut spec -> 64
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', kernelPath, '--cut', 'DoesNot->Exist'],
            out: out,
            err: err,
          ),
          64,
        );
        expect(err.toString(), contains('No graph edge matched'));

        // Out-of-range numeric --cut edge ID -> 64
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', kernelPath, '--cut', '999999'],
            out: out,
            err: err,
          ),
          64,
        );
        expect(err.toString(), contains('out of range'));
      },
    );

    test(
      '--cold-only does not poison cold subclass allocations via shared '
      'alloc_cone OR-nodes and enforces preservedNodes without starvation',
      () async {
        // Models:
        // 1. Shared `alloc_cone::` OR-node: `Base.describe` (runtime-hit) is
        //    inherited by BOTH `HotChild` (allocated) and `ColdChild`
        //    (allocated in cold branch). Cutting `Alloc(ColdChild)` breaks 0 B
        //    of hit code and must NOT be poisoned by `Base.describe`.
        // 2. Deeper cold cut vs shallower hit-breaking cut: `Hub.dispatch`
        //    (hit, reached via `runA` + `runB`) retains both `HotWork.run`
        //    (hit) and two independent calls (`coldRoot1`, `coldRoot2`) into
        //    `DeepCold.sink` (unhit). Cutting `runA`+`runB` (k=2) breaks
        //    `HotWork.run`; `--cold-only` must skip that and find the k=2
        //    cold-only cut (`coldRoot1` + `coldRoot2`) even with `--top 1`,
        //    and must report `uncuttable: true` when targeting a hit node.
        const coldOnlyDump = '''
main = app::main;
library from "package:cold_reg/main.dart" as app {
  abstract class Base extends core::Object {
    synthetic constructor •() → app::Base
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:11]
    method describe() → void {}
  }
  class HotChild extends app::Base {
    synthetic constructor •() → app::HotChild
      : super app::Base::•()
      ;
  }
  class ColdChild extends app::Base {
    synthetic constructor •() → app::ColdChild
      : super app::Base::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:12]
    method coldOnlyWork() → void {}
  }
  class DeepCold extends core::Object {
    static method sink() → void {}
  }
  class HotWork extends core::Object {
    static method run() → void {}
  }
  static method main() → void {
    final app::Base h = new app::HotChild::•();
    [@vm.call-site-attributes.metadata=receiverType:package:cold_reg/main.dart::Base] h.{app::Base::describe}(){() → void};
    final app::ColdChild c = new app::ColdChild::•();
    [@vm.call-site-attributes.metadata=receiverType:package:cold_reg/main.dart::ColdChild] c.{app::ColdChild::coldOnlyWork}(){() → void};
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::branchA] app::branchA();
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::branchB] app::branchB();
  }
  static method branchA() → void {
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::sharedHub] app::sharedHub();
  }
  static method branchB() → void {
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::sharedHub] app::sharedHub();
  }
  static method sharedHub() → void {
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::HotWork.run] app::HotWork::run();
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::coldRoot1] app::coldRoot1();
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::coldRoot2] app::coldRoot2();
  }
  static method coldRoot1() → void {
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::DeepCold.sink] app::DeepCold::sink();
  }
  static method coldRoot2() → void {
    [@vm.direct-call.metadata=library package:cold_reg/main.dart::DeepCold.sink] app::DeepCold::sink();
  }
}
library dart.core from "dart:core" as core {
  class Object {
    synthetic constructor •() → core::Object;
  }
}
''';

        const regManifest = ProbeManifest(
          moduleName: 'cold_reg.wasm',
          coverageExportName: '__cov',
          coverageMemoryIndex: 0,
          coveragePages: 1,
          originalWasmBytes: 3000,
          instrumentedWasmBytes: 3200,
          uninstrumentedCodeBytes: 2500,
          probes: [
            ProbeRecord(
              id: 0,
              wasmFunctionIndex: 1,
              definedFunctionOrdinal: 0,
              parentFunctionProbeId: 0,
              kind: ProbeKind.functionEntry,
              symbolName: 'main',
              fileUri: 'package:cold_reg/main.dart',
              uninstrumentedBytes: 100,
            ),
            ProbeRecord(
              id: 1,
              wasmFunctionIndex: 2,
              definedFunctionOrdinal: 1,
              parentFunctionProbeId: 1,
              kind: ProbeKind.functionEntry,
              symbolName: 'Base.describe',
              fileUri: 'package:cold_reg/main.dart',
              uninstrumentedBytes: 200,
            ),
            ProbeRecord(
              id: 2,
              wasmFunctionIndex: 3,
              definedFunctionOrdinal: 2,
              parentFunctionProbeId: 2,
              kind: ProbeKind.functionEntry,
              symbolName: 'ColdChild.coldOnlyWork',
              fileUri: 'package:cold_reg/main.dart',
              uninstrumentedBytes: 1200,
            ),
            ProbeRecord(
              id: 3,
              wasmFunctionIndex: 4,
              definedFunctionOrdinal: 3,
              parentFunctionProbeId: 3,
              kind: ProbeKind.functionEntry,
              symbolName: 'HotWork.run',
              fileUri: 'package:cold_reg/main.dart',
              uninstrumentedBytes: 300,
            ),
            ProbeRecord(
              id: 4,
              wasmFunctionIndex: 5,
              definedFunctionOrdinal: 4,
              parentFunctionProbeId: 4,
              kind: ProbeKind.functionEntry,
              symbolName: 'DeepCold.sink',
              fileUri: 'package:cold_reg/main.dart',
              uninstrumentedBytes: 700,
            ),
          ],
        );
        // Hit main (0), Base.describe (1), HotWork.run (3); ColdChild (2) &
        // DeepCold.sink (4) stay cold.
        final regHits = Uint8List.fromList([1, 1, 0, 1, 0]);

        final regKernel = p.join(tempDir.path, 'cold_reg.txt');
        final regManifestPath = p.join(tempDir.path, 'cold_reg_manifest.json');
        final regHitsPath = p.join(tempDir.path, 'cold_reg_hits.bin');
        File(regKernel).writeAsStringSync(coldOnlyDump);
        File(regManifestPath).writeAsStringSync(regManifest.encodeJson());
        File(regHitsPath).writeAsBytesSync(regHits);

        final out = StringBuffer();
        final err = StringBuffer();

        // 1. Alloc(ColdChild) must NOT be poisoned by Base.describe's
        //    alloc_cone OR-node!
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              regKernel,
              '--manifest',
              regManifestPath,
              '--hits',
              regHitsPath,
              '--target',
              'ColdChild.coldOnlyWork',
              '--cold-only',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final coldChildJson =
            jsonDecode(out.toString()) as Map<String, Object?>;
        final coldChildCuts =
            ((coldChildJson['search']! as Map<String, Object?>)['cutSets']!
                    as List<Object?>)
                .cast<Map<String, Object?>>();
        expect(
          coldChildCuts.any((c) {
            final edges = (c['cutEdges']! as List<Object?>)
                .cast<Map<String, Object?>>();
            return c['cutSize'] == 1 &&
                c['freedUnhitBytes'] == 1200 &&
                c['freedTotalBytes'] == 1200 &&
                edges.any((e) => e['kind'] == 'allocation');
          }),
          isTrue,
          reason:
              'Expected k=1 allocation cut for Alloc(ColdChild) under '
              '--cold-only (not poisoned by alloc_cone OR-node).',
        );

        // 2. Targeting a runtime-hit node under --cold-only reports
        //    uncuttable: true immediately.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              regKernel,
              '--manifest',
              regManifestPath,
              '--hits',
              regHitsPath,
              '--target',
              'HotWork.run',
              '--cold-only',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final hitTargetJson =
            jsonDecode(out.toString()) as Map<String, Object?>;
        final hitSearch = hitTargetJson['search']! as Map<String, Object?>;
        expect(hitSearch['uncuttable'], isTrue);
        expect(hitSearch['cutSets']! as List<Object?>, isEmpty);

        // 3. Preserved-breaking cut (`branchA`+`branchB`, which disconnects
        //    `HotWork.run`) is skipped so valid cold-only cut (`coldRoot1` +
        //    `coldRoot2` -> `DeepCold.sink`) is found even with `--top 1`.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              regKernel,
              '--manifest',
              regManifestPath,
              '--hits',
              regHitsPath,
              '--target',
              'DeepCold.sink',
              '--cold-only',
              '--max-k',
              '3',
              '--top',
              '1',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final deepJson = jsonDecode(out.toString()) as Map<String, Object?>;
        final deepCuts =
            ((deepJson['search']! as Map<String, Object?>)['cutSets']!
                    as List<Object?>)
                .cast<Map<String, Object?>>();
        expect(deepCuts, isNotEmpty);
        for (final cut in deepCuts) {
          expect(cut['freedTotalBytes'], cut['freedUnhitBytes']);
          expect(cut['freedUnhitBytes'] as int, greaterThanOrEqualTo(700));
        }
      },
    );

    test(
      'closure_wrapper probes with ambiguous recovered sourceSymbolName stay '
      'categorized as closure_wrapper rather than unmatched_dart',
      () {
        final builder = RetainerGraphBuilder();
        final rootId = builder.addNode(
          kind: RetainerNodeKind.root,
          key: programRootKey,
        );
        final aBuild = builder.addNode(
          kind: RetainerNodeKind.member,
          key: 'package:ui/widgets.dart::WidgetA.build',
          libraryUri: 'package:ui/widgets.dart',
          className: 'WidgetA',
          memberName: 'build',
        );
        final bBuild = builder.addNode(
          kind: RetainerNodeKind.member,
          key: 'package:ui/widgets.dart::WidgetB.build',
          libraryUri: 'package:ui/widgets.dart',
          className: 'WidgetB',
          memberName: 'build',
        );
        builder
          ..addEdge(from: rootId, to: aBuild, kind: RetainerEdgeKind.entryPoint)
          ..addEdge(
            from: rootId,
            to: bBuild,
            kind: RetainerEdgeKind.entryPoint,
          );

        const manifest = ProbeManifest(
          moduleName: 'closure_cat.wasm',
          coverageExportName: '__cov',
          coverageMemoryIndex: 0,
          coveragePages: 1,
          originalWasmBytes: 400,
          instrumentedWasmBytes: 450,
          uninstrumentedCodeBytes: 180,
          probes: [
            ProbeRecord(
              id: 0,
              wasmFunctionIndex: 1,
              definedFunctionOrdinal: 0,
              parentFunctionProbeId: 0,
              kind: ProbeKind.functionEntry,
              symbolName:
                  'closure wrapper at package:ui/widgets.dart:42:9 trampoline',
              fileUri: 'package:ui/widgets.dart',
              sourceSymbolName: 'build',
              uninstrumentedBytes: 180,
            ),
          ],
        );

        final result = joinProbeManifestWithRetainerGraph(
          builder.build(),
          manifest,
        );
        expect(result.stats.matchedFunctions, 0);
        expect(result.stats.unmatchedFunctions, 1);
        expect(
          result.stats.unmatchedUnhitBytesByCategory['closure_wrapper'],
          180,
        );
        expect(
          result.stats.unmatchedUnhitBytesByCategory.containsKey(
            'unmatched_dart',
          ),
          isFalse,
        );
        expect(result.stats.topUnmatched.single.category, 'closure_wrapper');
      },
    );

    test(
      'disambiguates dual-package labels, warns on ambiguous --cut, supports '
      'package-qualified --cut, --extra-depth, --max-time, and --raw-chains',
      () async {
        const dualDump = '''
main = app::main;
library from "package:app/main.dart" as app {
  static method main() → void {
    [@vm.direct-call.metadata=library package:material_ui/theme.dart::Theme.of] mat::Theme::of();
    [@vm.direct-call.metadata=library package:flutter/theme.dart::Theme.of] flu::Theme::of();
    [@vm.direct-call.metadata=library package:app/chain.dart::ChainA.enter] ch::ChainA::enter();
    [@vm.direct-call.metadata=library package:app/sibling.dart::Sibling.work] sib::Sibling::work();
  }
}
library from "package:material_ui/theme.dart" as mat {
  class Theme extends core::Object {
    static method of() → void {
      [@vm.direct-call.metadata=library package:material_ui/theme.dart::CupertinoBasedMaterialThemeData.new] new mat::CupertinoBasedMaterialThemeData::•();
    }
  }
  class CupertinoBasedMaterialThemeData extends core::Object {
    constructor •() → mat::CupertinoBasedMaterialThemeData
      : super core::Object::•() {
      [@vm.direct-call.metadata=library package:mcu/hct.dart::HctSolver.solve] mcu::HctSolver::solve();
    }
  }
}
library from "package:flutter/theme.dart" as flu {
  class Theme extends core::Object {
    static method of() → void {
      [@vm.direct-call.metadata=library package:flutter/theme.dart::CupertinoBasedMaterialThemeData.new] new flu::CupertinoBasedMaterialThemeData::•();
    }
  }
  class CupertinoBasedMaterialThemeData extends core::Object {
    constructor •() → flu::CupertinoBasedMaterialThemeData
      : super core::Object::•() {
      [@vm.direct-call.metadata=library package:mcu/hct.dart::HctSolver.solve] mcu::HctSolver::solve();
    }
  }
}
library from "package:mcu/hct.dart" as mcu {
  class HctSolver extends core::Object {
    static method solve() → void {}
  }
}
library from "package:app/chain.dart" as ch {
  class ChainA extends core::Object {
    static method enter() → void {
      [@vm.direct-call.metadata=library package:app/chain.dart::ChainB.mid] ch::ChainB::mid();
    }
  }
  class ChainB extends core::Object {
    static method mid() → void {
      [@vm.direct-call.metadata=library package:app/chain.dart::ChainC.leaf] ch::ChainC::leaf();
    }
  }
  class ChainC extends core::Object {
    static method leaf() → void {}
  }
}
library from "package:app/sibling.dart" as sib {
  class Sibling extends core::Object {
    static method work() → void {}
  }
}
library dart.core from "dart:core" as core {
  class Object {
    synthetic constructor •() → core::Object;
  }
}
''';

        const dualManifest = ProbeManifest(
          moduleName: 'dual.wasm',
          coverageExportName: '__cov',
          coverageMemoryIndex: 0,
          coveragePages: 1,
          originalWasmBytes: 10000,
          instrumentedWasmBytes: 10500,
          uninstrumentedCodeBytes: 4220,
          probes: [
            ProbeRecord(
              id: 0,
              wasmFunctionIndex: 1,
              definedFunctionOrdinal: 0,
              parentFunctionProbeId: 0,
              kind: ProbeKind.functionEntry,
              symbolName: 'main',
              fileUri: 'package:app/main.dart',
              uninstrumentedBytes: 100,
            ),
            ProbeRecord(
              id: 1,
              wasmFunctionIndex: 2,
              definedFunctionOrdinal: 1,
              parentFunctionProbeId: 1,
              kind: ProbeKind.functionEntry,
              symbolName: 'Theme.of',
              fileUri: 'package:material_ui/theme.dart',
              uninstrumentedBytes: 80,
            ),
            ProbeRecord(
              id: 2,
              wasmFunctionIndex: 3,
              definedFunctionOrdinal: 2,
              parentFunctionProbeId: 2,
              kind: ProbeKind.functionEntry,
              symbolName: 'CupertinoBasedMaterialThemeData',
              fileUri: 'package:material_ui/theme.dart',
              uninstrumentedBytes: 200,
            ),
            ProbeRecord(
              id: 3,
              wasmFunctionIndex: 4,
              definedFunctionOrdinal: 3,
              parentFunctionProbeId: 3,
              kind: ProbeKind.functionEntry,
              symbolName: 'Theme.of',
              fileUri: 'package:flutter/theme.dart',
              uninstrumentedBytes: 90,
            ),
            ProbeRecord(
              id: 4,
              wasmFunctionIndex: 5,
              definedFunctionOrdinal: 4,
              parentFunctionProbeId: 4,
              kind: ProbeKind.functionEntry,
              symbolName: 'CupertinoBasedMaterialThemeData',
              fileUri: 'package:flutter/theme.dart',
              uninstrumentedBytes: 250,
            ),
            ProbeRecord(
              id: 5,
              wasmFunctionIndex: 6,
              definedFunctionOrdinal: 5,
              parentFunctionProbeId: 5,
              kind: ProbeKind.functionEntry,
              symbolName: 'HctSolver.solve',
              fileUri: 'package:mcu/hct.dart',
              uninstrumentedBytes: 1000,
            ),
            ProbeRecord(
              id: 6,
              wasmFunctionIndex: 7,
              definedFunctionOrdinal: 6,
              parentFunctionProbeId: 6,
              kind: ProbeKind.functionEntry,
              symbolName: 'ChainA.enter',
              fileUri: 'package:app/chain.dart',
              uninstrumentedBytes: 100,
            ),
            ProbeRecord(
              id: 7,
              wasmFunctionIndex: 8,
              definedFunctionOrdinal: 7,
              parentFunctionProbeId: 7,
              kind: ProbeKind.functionEntry,
              symbolName: 'ChainB.mid',
              fileUri: 'package:app/chain.dart',
              uninstrumentedBytes: 100,
            ),
            ProbeRecord(
              id: 8,
              wasmFunctionIndex: 9,
              definedFunctionOrdinal: 8,
              parentFunctionProbeId: 8,
              kind: ProbeKind.functionEntry,
              symbolName: 'ChainC.leaf',
              fileUri: 'package:app/chain.dart',
              uninstrumentedBytes: 1800,
            ),
            ProbeRecord(
              id: 9,
              wasmFunctionIndex: 10,
              definedFunctionOrdinal: 9,
              parentFunctionProbeId: 9,
              kind: ProbeKind.functionEntry,
              symbolName: 'Sibling.work',
              fileUri: 'package:app/sibling.dart',
              uninstrumentedBytes: 500,
            ),
          ],
        );
        // Hit main (0), material_ui Theme.of (1), flutter Theme.of (3).
        final dualHits = Uint8List.fromList([1, 1, 0, 1, 0, 0, 0, 0, 0, 0]);

        final dualKernelPath = p.join(tempDir.path, 'dual.txt');
        final dualManifestPath = p.join(tempDir.path, 'dual_manifest.json');
        final dualHitsPath = p.join(tempDir.path, 'dual_hits.bin');
        File(dualKernelPath).writeAsStringSync(dualDump);
        File(dualManifestPath).writeAsStringSync(dualManifest.encodeJson());
        File(dualHitsPath).writeAsBytesSync(dualHits);

        final out = StringBuffer();
        final err = StringBuffer();

        // 1. Default overview collapses the 3-hop ChainA->ChainB->ChainC chain
        //    so Sibling.work surfaces at rank #2!
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              dualKernelPath,
              '--manifest',
              dualManifestPath,
              '--hits',
              dualHitsPath,
              '--cold-only',
              '--top',
              '2',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final collapsedText = out.toString();
        expect(collapsedText, contains('chain of 3 edges'));
        expect(collapsedText, contains('app:Sibling.work'));

        // 2. `--raw-chains` disables collapsing, showing ChainA & ChainB in
        //    top 2 without Sibling.work.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              dualKernelPath,
              '--manifest',
              dualManifestPath,
              '--hits',
              dualHitsPath,
              '--cold-only',
              '--raw-chains',
              '--top',
              '2',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final rawJson = jsonDecode(out.toString()) as Map<String, Object?>;
        expect(rawJson['collapseChains'], isFalse);
        final rawCuts = (rawJson['singleCuts']! as List<Object?>)
            .cast<Map<String, Object?>>();
        expect(rawCuts, hasLength(2));
        expect(rawCuts[0]['freedUnhitBytes'], 2000);
        expect(rawCuts[1]['freedUnhitBytes'], 1900);

        // 3. Target mode shows distinct `material_ui:Theme.of` and
        //    `flutter:Theme.of` labels and respects `--extra-depth` +
        //    `--max-time`.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              dualKernelPath,
              '--manifest',
              dualManifestPath,
              '--hits',
              dualHitsPath,
              '--target',
              'package:mcu',
              '--cold-only',
              '--max-k',
              '5',
              '--extra-depth',
              '0',
              '--max-time',
              '10',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final targetText = out.toString();
        expect(targetText, contains('material_ui:Theme.of'));
        expect(targetText, contains('flutter:Theme.of'));
        expect(targetText, contains('extra-depth: 0, max-time: 10s'));

        // 4. Package-qualified `--cut` cuts ONLY `material_ui`, leaving `mcu`
        //    still reachable via `flutter` and emitting no ambiguity warning.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              dualKernelPath,
              '--manifest',
              dualManifestPath,
              '--hits',
              dualHitsPath,
              '--cut',
              'material_ui:Theme.of->CupertinoBasedMaterialThemeData',
              '--target',
              'package:mcu',
              '--json',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final scopedCut = jsonDecode(out.toString()) as Map<String, Object?>;
        expect(scopedCut.containsKey('cutWarnings'), isFalse);
        expect(
          (scopedCut['counterfactual']!
              as Map<String, Object?>)['freedUnhitBytes'],
          200,
        );
        expect(
          (scopedCut['targetCheck']!
              as Map<String, Object?>)['fullyDisconnected'],
          isFalse,
        );

        // 5. Unqualified `--cut` matching both `flutter` and `material_ui`
        //    emits an explicit cross-package disambiguation warning.
        out.clear();
        expect(
          await runWasmWalkCli(
            [
              'retainers',
              '--kernel',
              dualKernelPath,
              '--manifest',
              dualManifestPath,
              '--hits',
              dualHitsPath,
              '--cut',
              'Theme.of->CupertinoBasedMaterialThemeData',
              '--target',
              'package:mcu',
            ],
            out: out,
            err: err,
          ),
          0,
          reason: err.toString(),
        );
        final ambigText = out.toString();
        expect(ambigText, contains('Warning: --cut'));
        expect(ambigText, contains('package:flutter'));
        expect(ambigText, contains('package:material_ui'));
        expect(ambigText, contains('frees 1450 B unhit'));

        // 6. Negative `--extra-depth` and `--max-time` fail with exit 64.
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', dualKernelPath, '--extra-depth', '-1'],
            out: out,
            err: err,
          ),
          64,
        );
        err.clear();
        expect(
          await runWasmWalkCli(
            ['retainers', '--kernel', dualKernelPath, '--max-time', '-5'],
            out: out,
            err: err,
          ),
          64,
        );
      },
    );

    test('blocks cross-package and SDK-to-package false-positive attribution, '
        'normalizes Windows backslash file URIs, and handles --top 0 & '
        'zero-edge CLI edge cases', () async {
      // 1. Cross-package & SDK-to-package non-misattribution + Windows URI.
      final builder = RetainerGraphBuilder();
      final rootId = builder.addNode(
        kind: RetainerNodeKind.root,
        key: programRootKey,
      );
      final barId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:bar/src/shared.dart::Helper.run',
        libraryUri: 'package:bar/src/shared.dart',
        className: 'Helper',
        memberName: 'run',
      );
      final winId = builder.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:win_pkg/src/widget.dart::WinWidget.build',
        libraryUri: 'package:win_pkg/src/widget.dart',
        className: 'WinWidget',
        memberName: 'build',
      );
      builder
        ..addEdge(from: rootId, to: barId, kind: RetainerEdgeKind.entryPoint)
        ..addEdge(from: rootId, to: winId, kind: RetainerEdgeKind.entryPoint);

      const crossManifest = ProbeManifest(
        moduleName: 'cross_pkg.wasm',
        coverageExportName: '__cov',
        coverageMemoryIndex: 0,
        coveragePages: 1,
        originalWasmBytes: 1000,
        instrumentedWasmBytes: 1200,
        uninstrumentedCodeBytes: 600,
        probes: [
          // Explicit `package:foo` with identical relPath & symbol as `bar`:
          // MUST stay unmatched (never leak into `package:bar`).
          ProbeRecord(
            id: 0,
            wasmFunctionIndex: 1,
            definedFunctionOrdinal: 0,
            parentFunctionProbeId: 0,
            kind: ProbeKind.functionEntry,
            symbolName: 'Helper.run',
            fileUri: 'package:foo/src/shared.dart',
            uninstrumentedBytes: 150,
          ),
          // Explicit SDK URI with identical symbol as `package:bar`:
          // MUST stay unmatched (never leak into `package:bar`).
          ProbeRecord(
            id: 1,
            wasmFunctionIndex: 2,
            definedFunctionOrdinal: 1,
            parentFunctionProbeId: 1,
            kind: ProbeKind.functionEntry,
            symbolName: 'Helper.run',
            fileUri: 'org-dartlang-sdk:///dart-sdk/lib/core/helper.dart',
            uninstrumentedBytes: 120,
          ),
          // Explicit `dart:` URI with identical symbol: MUST stay unmatched.
          ProbeRecord(
            id: 2,
            wasmFunctionIndex: 3,
            definedFunctionOrdinal: 2,
            parentFunctionProbeId: 2,
            kind: ProbeKind.functionEntry,
            symbolName: 'Helper.run',
            fileUri: 'dart:core',
            uninstrumentedBytes: 130,
          ),
          // Windows backslash file:// URI MUST normalize to `package:win_pkg`.
          ProbeRecord(
            id: 3,
            wasmFunctionIndex: 4,
            definedFunctionOrdinal: 3,
            parentFunctionProbeId: 3,
            kind: ProbeKind.functionEntry,
            symbolName: 'WinWidget.build',
            fileUri:
                r'file:///C:\Users\dev\.pub-cache\hosted\pub.dev\win_pkg-1.2.0\lib\src\widget.dart',
            uninstrumentedBytes: 200,
          ),
        ],
      );

      final joined = joinProbeManifestWithRetainerGraph(
        builder.build(),
        crossManifest,
      );
      expect(joined.stats.matchedFunctions, 1);
      expect(joined.stats.unmatchedFunctions, 3);
      expect(joined.graph.nodes[barId].totalBytes, 0);
      expect(joined.graph.nodes[winId].totalBytes, 200);

      // 2. CLI `--top 0` in `--target` mode returns empty cutSets/witnesses.
      final out = StringBuffer();
      final err = StringBuffer();
      expect(
        await runWasmWalkCli(
          [
            'retainers',
            '--kernel',
            kernelPath,
            '--target',
            'package:mcu',
            '--top',
            '0',
            '--json',
          ],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      final top0 = jsonDecode(out.toString()) as Map<String, Object?>;
      final top0Search = top0['search']! as Map<String, Object?>;
      expect(top0Search['cutSets']! as List<Object?>, isEmpty);
      expect(top0Search['alreadyUnreachable'], isFalse);
      expect(top0['witnesses']! as List<Object?>, isEmpty);

      // 3. Absent target text output skips redundant 'already unreachable'.
      out.clear();
      expect(
        await runWasmWalkCli(
          ['retainers', '--kernel', kernelPath, '--target', 'package:absent'],
          out: out,
          err: err,
        ),
        0,
        reason: err.toString(),
      );
      expect(out.toString(), contains('No matching nodes found'));
      expect(out.toString(), isNot(contains('already unreachable')));

      // 4. Zero-edge graph reports clean message on numeric `--cut 0`.
      final emptyKernelPath = p.join(tempDir.path, 'empty.txt');
      File(emptyKernelPath).writeAsStringSync('');
      err.clear();
      expect(
        await runWasmWalkCli(
          ['retainers', '--kernel', emptyKernelPath, '--cut', '0'],
          out: out,
          err: err,
        ),
        64,
      );
      expect(err.toString(), contains('Graph has no edges'));
      expect(err.toString(), isNot(contains('0..-1')));
    });
  });
}
