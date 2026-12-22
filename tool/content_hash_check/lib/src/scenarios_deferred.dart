// Copyright (c) 2026, Kevin Moore. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

import 'builder.dart';
import 'chrome.dart';
import 'entrypoints.dart';
import 'hosting.dart';
import 'scenario.dart';

/// Deep Design B deferred-loading verification scenarios (`S11.*`).
///
/// Running `--only S11` executes the entire suite; individual sub-scenarios
/// can also be targeted (e.g. `--only S11.wasm`, `--only S11.overlay`).
List<Scenario> deferredScenarios() => <Scenario>[
  DeferredLayoutScenario(),
  DeferredLiveScenario(wasm: false),
  DeferredLiveScenario(wasm: true),
  DeferredBaseHrefScenario(),
  DeferredStaticAssetsUrlScenario(),
  DeferredOverlayDeployScenario(),
  DeferredAtomicSpaScenario(),
  DeferredIncrementalRebuildScenario(),
];

const String _deferredTarget = 'lib/main_deferred.dart';

const String _staticAssetsIndexHtml = r'''
<!DOCTYPE html>
<html>
<head>
  <base href="$FLUTTER_BASE_HREF">
  <meta charset="UTF-8">
  <link rel="icon" href="data:,">
  <title>static_assets_url deferred</title>
</head>
<body>
  <script>window.__staticAssetsUrl = "$FLUTTER_STATIC_ASSETS_URL";</script>
  <script>{{flutter_bootstrap_js}}</script>
</body>
</html>
''';

const String _staticAssetsBootstrapJs = '''
{{flutter_js}}
{{flutter_build_config}}
_flutter.loader.load({
  config: {
    entrypointBaseUrl: window.__staticAssetsUrl,
    assetBase: window.__staticAssetsUrl,
    canvasKitBaseUrl: window.__staticAssetsUrl + 'canvaskit/',
  },
});
''';

BuildOptions _deferredBuildOptions(
  String version, {
  required bool wasm,
  bool contentHash = true,
  bool sourceMaps = true,
  String? baseHref,
  String? staticAssetsUrl,
  String? customIndexHtml,
  String? customBootstrapJs,
  bool expandWildcardAssets = false,
  List<String> extraArgs = const <String>[],
}) => BuildOptions(
  version: version,
  target: _deferredTarget,
  contentHash: contentHash,
  wasm: wasm,
  sourceMaps: sourceMaps,
  baseHref: baseHref,
  staticAssetsUrl: staticAssetsUrl,
  customIndexHtml: customIndexHtml,
  customBootstrapJs: customBootstrapJs,
  expandWildcardAssets: expandWildcardAssets,
  extraArgs: <String>[
    if (wasm) '--enable-wasm-deferred-loading' else '--no-wasm-dry-run',
    ...extraArgs,
  ],
);

Map<String, Object?>? _parseBuildConfig(String bootstrapBody) {
  final match = RegExp(r'_flutter\.buildConfig\s*=\s*\{')
      .firstMatch(bootstrapBody);
  if (match == null) return null;
  final raw = _sliceBalancedObject(bootstrapBody, match.end - 1);
  if (raw == null) return null;
  try {
    final decoded = json.decode(raw);
    return decoded is Map<String, Object?> ? decoded : null;
  } on FormatException {
    return null;
  }
}

String? _sliceBalancedObject(String input, int start) {
  var depth = 0;
  var i = start;
  while (i < input.length) {
    final code = input.codeUnitAt(i);
    if (code == 0x22) {
      i = _skipJsonString(input, i + 1);
      continue;
    }
    if (code == 0x7b) {
      depth++;
    } else if (code == 0x7d) {
      depth--;
      if (depth == 0) return input.substring(start, i + 1);
    }
    i++;
  }
  return null;
}

int _skipJsonString(String input, int start) {
  var i = start;
  while (i < input.length) {
    final code = input.codeUnitAt(i);
    if (code == 0x5c) {
      i += 2;
      continue;
    }
    if (code == 0x22) return i + 1;
    i++;
  }
  return input.length;
}

({String? jsPath, String? wasmPath, String? mjsPath}) _extractBuildPaths(
  Map<String, Object?>? buildConfig,
) {
  final rawBuilds = buildConfig?['builds'];
  final builds = rawBuilds is List<Object?>
      ? rawBuilds.whereType<Map<String, Object?>>().toList()
      : const <Map<String, Object?>>[];
  String? jsPath;
  String? wasmPath;
  String? mjsPath;
  for (final b in builds) {
    jsPath ??= b['mainJsPath'] as String?;
    wasmPath ??= b['mainWasmPath'] as String?;
    mjsPath ??= b['jsSupportRuntimePath'] as String?;
  }
  return (jsPath: jsPath, wasmPath: wasmPath, mjsPath: mjsPath);
}

bool _isValidSourceMapV3(String body) {
  try {
    final decoded = json.decode(body);
    if (decoded case {
      'version': 3,
      'sources': final List<Object?> sources,
      'mappings': final String mappings,
    }) {
      return sources.isNotEmpty && mappings.isNotEmpty;
    }
    return false;
  } on FormatException {
    return false;
  }
}

List<String> _listFlutterBuildSubdirs(Directory outDir) {
  final fbDir = Directory(p.join(outDir.path, 'flutter_build'));
  if (!fbDir.existsSync()) return const <String>[];
  return fbDir
      .listSync()
      .whereType<Directory>()
      .map((d) => p.basename(d.path))
      .toList()
    ..sort();
}

/// S11.layout: verifies Design B output directory layout, separate JS vs. Wasm
/// hashes, deferred chunk + source map files, `precache_manifest.json`,
/// `_flutter.buildConfig` (`wasmHashes` non-bloat), and `UrlChecker` +
/// `StaticAuditor` parity.
class DeferredLayoutScenario extends Scenario {
  @override
  String get id => 'S11.layout';

  @override
  String get title =>
      'Design B deferred output layout, source maps, manifest & audit';

  @override
  String get description =>
      'Verifies flutter_build/<js-hash>/ and flutter_build/<wasm-hash>/ layout, '
      'deferred chunks + .map files, precache_manifest.json, wasmHashes '
      'exclusion, and UrlChecker + StaticAuditor.';

  static final RegExp _sourceMapDirective = RegExp(
    r'//[#@]\s*sourceMappingURL=(\S+)\s*$',
    multiLine: true,
  );

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final b = await ctx.build(_deferredBuildOptions('v1', wasm: true));
    result.builds.add(b.toJson());
    final layoutStep = result.step('Design B directory & source-map layout');
    layoutStep.check('build succeeded', b.succeeded, b.stderr.trim());
    if (!b.succeeded) return;

    final files = b.fileHashes();
    final relPaths = files.keys.toSet();
    final bootstrap = File(p.join(b.outDir.path, 'flutter_bootstrap.js'))
        .readAsStringSync();
    final buildConfig = _parseBuildConfig(bootstrap);
    final paths = _extractBuildPaths(buildConfig);
    final jsHash = paths.jsPath != null
        ? flutterBuildHashOf(paths.jsPath!)
        : null;
    final wasmHash = paths.wasmPath != null
        ? flutterBuildHashOf(paths.wasmPath!)
        : null;

    layoutStep.check(
      'mainJsPath uses flutter_build/<js-hash>/main.dart.js',
      jsHash != null && paths.jsPath == 'flutter_build/$jsHash/main.dart.js',
      'mainJsPath=${paths.jsPath}',
    );
    layoutStep.check(
      'mainWasmPath & jsSupportRuntimePath use flutter_build/<wasm-hash>/',
      wasmHash != null &&
          paths.wasmPath == 'flutter_build/$wasmHash/main.dart.wasm' &&
          paths.mjsPath == 'flutter_build/$wasmHash/main.dart.mjs',
      'wasm=${paths.wasmPath} mjs=${paths.mjsPath}',
    );
    layoutStep.check(
      'separate JS vs. Wasm hashes',
      jsHash != null && wasmHash != null && jsHash != wasmHash,
      'js=$jsHash wasm=$wasmHash',
    );
    final subdirs = _listFlutterBuildSubdirs(b.outDir);
    layoutStep.check(
      'flutter_build/ contains exactly the JS and Wasm hash directories',
      subdirs.length == 2 &&
          subdirs.contains(jsHash) &&
          subdirs.contains(wasmHash),
      subdirs.join(', '),
    );

    final rootMainFiles =
        relPaths
            .where(
              (f) =>
                  !f.contains('/') &&
                  (f.startsWith('main.dart') ||
                      f.endsWith('.part.js') ||
                      f.endsWith('.part.js.map') ||
                      f.contains('_module')),
            )
            .toList()
          ..sort();
    layoutStep.check(
      'zero unhashed root main.dart.* / .map / deferred chunk files',
      rootMainFiles.isEmpty,
      rootMainFiles.join(', '),
    );

    if (jsHash != null) {
      _verifyJsArtifacts(layoutStep, b.outDir, relPaths, jsHash);
    }
    if (wasmHash != null) {
      _verifyWasmArtifacts(layoutStep, b.outDir, relPaths, wasmHash);
    }

    _verifyBuildConfigWasmHashes(layoutStep, buildConfig);
    _verifyPrecacheManifest(result, b.outDir, files, jsHash, wasmHash);
    await _verifyAuditTools(ctx, result, b);
  }

  static void _verifyJsArtifacts(
    Step step,
    Directory outDir,
    Set<String> relPaths,
    String jsHash,
  ) {
    final prefix = 'flutter_build/$jsHash/';
    final jsParts =
        relPaths
            .where((f) => f.startsWith(prefix) && f.endsWith('.part.js'))
            .toList()
          ..sort();
    step.check(
      'JS deferred .part.js files exist in $prefix',
      jsParts.length >= 2,
      jsParts.join(', '),
    );
    final jsScripts = <String>['${prefix}main.dart.js', ...jsParts];
    final badMaps = <String>[];
    for (final script in jsScripts) {
      final mapRel = '$script.map';
      if (!relPaths.contains(mapRel)) {
        badMaps.add('missing $mapRel');
        continue;
      }
      final body = File(p.join(outDir.path, script)).readAsStringSync();
      final match = _sourceMapDirective.firstMatch(body);
      final expectedTarget = '${p.posix.basename(script)}.map';
      if (match?.group(1) != expectedTarget) {
        badMaps.add('$script sourceMappingURL=${match?.group(1)}');
      }
      final mapBody = File(p.join(outDir.path, mapRel)).readAsStringSync();
      if (!_isValidSourceMapV3(mapBody)) {
        badMaps.add('invalid Source Map v3: $mapRel');
      }
    }
    step.check(
      'main.dart.js and all .part.js files have valid sibling .map files',
      badMaps.isEmpty,
      badMaps.take(5).join(' | '),
    );
  }

  static void _verifyWasmArtifacts(
    Step step,
    Directory outDir,
    Set<String> relPaths,
    String wasmHash,
  ) {
    final prefix = 'flutter_build/$wasmHash/';
    final wasmModules =
        relPaths
            .where(
              (f) =>
                  f.startsWith(prefix) &&
                  f.contains('_module') &&
                  f.endsWith('.wasm'),
            )
            .toList()
          ..sort();
    step.check(
      'Wasm deferred _moduleN.wasm files exist in $prefix',
      wasmModules.length >= 2,
      wasmModules.join(', '),
    );
    step.check(
      'main.dart.mjs exists in $prefix',
      relPaths.contains('${prefix}main.dart.mjs'),
    );
    final allWasm = <String>['${prefix}main.dart.wasm', ...wasmModules];
    final badWasmMaps = <String>[];
    for (final wasmRel in allWasm) {
      final mapRel = '$wasmRel.map';
      if (!relPaths.contains(mapRel)) {
        badWasmMaps.add('missing $mapRel');
        continue;
      }
      final mapBody = File(p.join(outDir.path, mapRel)).readAsStringSync();
      if (!_isValidSourceMapV3(mapBody)) {
        badWasmMaps.add('invalid Source Map v3: $mapRel');
      }
    }
    step.check(
      'main.dart.wasm and all _moduleN.wasm files have valid sibling .wasm.map files',
      badWasmMaps.isEmpty,
      badWasmMaps.take(5).join(' | '),
    );
  }

  static void _verifyBuildConfigWasmHashes(
    Step step,
    Map<String, Object?>? buildConfig,
  ) {
    final rawWasmHashes = buildConfig?['wasmHashes'];
    final wasmHashes = rawWasmHashes is Map<String, Object?>
        ? rawWasmHashes
        : const <String, Object?>{};
    final leakedAppWasm = wasmHashes.keys
        .where(
          (k) =>
              k.contains('main.dart') ||
              k.contains('_module') ||
              k.contains('flutter_build'),
        )
        .toList();
    step.check(
      '_flutter.buildConfig.wasmHashes does not bloat with app .wasm modules',
      leakedAppWasm.isEmpty,
      leakedAppWasm.isEmpty
          ? 'wasmHashes keys=${wasmHashes.keys.toList()}'
          : 'leaked: ${leakedAppWasm.join(', ')}',
    );
  }

  static void _verifyPrecacheManifest(
    ScenarioResult result,
    Directory outDir,
    Map<String, String> diskHashes,
    String? jsHash,
    String? wasmHash,
  ) {
    final step = result.step('precache_manifest.json Design B invariants');
    final manifestFile = File(p.join(outDir.path, 'precache_manifest.json'));
    step.check('precache_manifest.json exists', manifestFile.existsSync());
    if (!manifestFile.existsSync()) return;

    final decoded =
        json.decode(manifestFile.readAsStringSync()) as Map<String, Object?>;
    final entries = (decoded['entries'] as List<Object?>)
        .cast<Map<String, Object?>>();
    final byUrl = <String, Map<String, Object?>>{
      for (final e in entries) e['url']! as String: e,
    };

    final mapLeaks = byUrl.keys
        .where((u) => u.endsWith('.map') || u.endsWith('.symbols'))
        .toList();
    step.check(
      'precache_manifest.json excludes .map and .symbols',
      mapLeaks.isEmpty,
      mapLeaks.join(', '),
    );

    final fbDiskRuntime =
        diskHashes.keys
            .where(
              (f) =>
                  f.startsWith('flutter_build/') &&
                  !f.endsWith('.map') &&
                  !f.endsWith('.symbols'),
            )
            .toList()
          ..sort();
    final badEntries = <String>[];
    for (final rel in fbDiskRuntime) {
      final e = byUrl[rel];
      if (e == null) {
        badEntries.add('missing $rel');
        continue;
      }
      final expectedHash = diskHashes[rel]!.substring(0, 8);
      final expectedSize = File(p.join(outDir.path, rel)).lengthSync();
      if (e['urlHashed'] != true ||
          e['hash'] != expectedHash ||
          e['size'] != expectedSize) {
        badEntries.add(
          '$rel (urlHashed=${e['urlHashed']}, hash=${e['hash']} vs '
          '$expectedHash, size=${e['size']} vs $expectedSize)',
        );
      }
    }
    step.check(
      'every flutter_build/<hash>/* runtime file has urlHashed:true and exact per-file hash+size',
      fbDiskRuntime.isNotEmpty && badEntries.isEmpty,
      badEntries.isEmpty
          ? '${fbDiskRuntime.length} flutter_build/ entries verified '
                '(js=$jsHash, wasm=$wasmHash)'
          : badEntries.take(5).join(' | '),
    );
  }

  static Future<void> _verifyAuditTools(
    ScenarioContext ctx,
    ScenarioResult result,
    BuildResult build,
  ) async {
    final step = result.step('UrlChecker & StaticAuditor on Design B deploy');
    final host = await ctx.host(
      HeaderPolicy.firebaseRules,
      spaRewrite: true,
      useFirebaseEmulator: ctx.useFirebaseEmulator,
    );
    try {
      await host.deployAtomic(build.outDir);
      final checkReport = await UrlChecker(
        host.baseUri.toString(),
        requireWasm: true,
      ).analyze();
      step.check(
        'UrlChecker passes Design B deploy under firebaseRules (0 fail, 0 warn)',
        !checkReport.hasFailures && !checkReport.hasWarnings,
        checkReport.findings
            .where((f) => f.severity != Severity.ok)
            .map((f) => f.toString())
            .join(' | '),
      );
      final auditor = StaticAuditor(allowPrivateIps: true, requireWasm: true);
      try {
        final staticReport = await auditor.audit(host.baseUri.toString());
        step.check(
          'StaticAuditor reports optimal cachingPosture and usesContentHash=true',
          !staticReport.hasFailures &&
              staticReport.cachingPosture == CachingPosture.optimal &&
              staticReport.buildConfig?.usesContentHash == true,
          'posture=${staticReport.cachingPosture?.name} '
              'usesContentHash=${staticReport.buildConfig?.usesContentHash} '
              'fails=${staticReport.findings.where((f) => f.severity == FindingSeverity.fail).map((f) => f.title).join(', ')}',
        );
      } finally {
        auditor.close();
      }
    } finally {
      await host.stop();
    }
  }
}

/// S11.js & S11.wasm: live headless Chrome E2E verification of `deferred as`
/// `loadLibrary()` in both JS (`dart2js`) and Wasm (`dart2wasm`) modes.
class DeferredLiveScenario extends Scenario {
  DeferredLiveScenario({required this.wasm});

  final bool wasm;

  @override
  String get id => wasm ? 'S11.wasm' : 'S11.js';

  @override
  String get title =>
      'live Chrome deferred loadLibrary() (${wasm ? 'Wasm' : 'JS'})';

  @override
  String get description =>
      'Loads main_deferred.dart in Chrome under firebaseRules, confirms '
      'deferred chunks are lazy, triggers lib1 & lib2, and verifies 200 OK '
      'immutable fetches from flutter_build/<hash>/.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final build = await ctx.build(_deferredBuildOptions('v1', wasm: wasm));
    result.builds.add(build.toJson());
    if (!build.succeeded) {
      result.error = 'build failed: ${build.stderr}';
      return;
    }

    final host = await ctx.host(
      HeaderPolicy.firebaseRules,
      spaRewrite: true,
      useFirebaseEmulator: ctx.useFirebaseEmulator,
    );
    final profile = ctx.freshProfile(id);
    try {
      await host.deployAtomic(build.outDir);
      final chrome = await ctx.chrome(profile);
      try {
        final bootStep = result.step('cold boot (${wasm ? 'Wasm' : 'JS'})');
        final report = await loadAndCapture(
          bootStep,
          chrome,
          host,
          host.baseUri,
        );
        checkHealthyLoad(bootStep, chrome, report, expectedVersion: 'v1');
        _checkActiveRuntimeBoot(bootStep, chrome, wasm: wasm);
        _checkNoEagerDeferredFetch(bootStep, chrome, wasm: wasm);
        if (wasm) {
          await _checkChromeWasmSourceMap(bootStep, chrome);
        }

        await _triggerAndVerifyDeferred(
          result.step('trigger lib1 loadLibrary()'),
          chrome,
          host,
          libName: 'lib1',
          expectedGreeting: 'hello from deferred_lib (v1)',
          wasm: wasm,
          expectedPathPrefix: '/flutter_build/',
        );
        await _triggerAndVerifyDeferred(
          result.step('trigger lib2 loadLibrary()'),
          chrome,
          host,
          libName: 'lib2',
          expectedGreeting: 'hello from deferred_lib_two (v1)',
          wasm: wasm,
          expectedPathPrefix: '/flutter_build/',
        );
      } finally {
        await chrome.close();
      }
    } finally {
      await host.stop();
    }
  }
}

/// S11.baseHref: live Chrome deferred loading under `--base-href /sub/` for
/// both JS and Wasm modes.
class DeferredBaseHrefScenario extends Scenario {
  @override
  String get id => 'S11.baseHref';

  @override
  String get title =>
      'deferred loadLibrary() under --base-href /sub/ (JS + Wasm)';

  @override
  String get description =>
      'Verifies deferred .part.js and _moduleN.wasm resolve under '
      '/sub/flutter_build/<hash>/ when built with --base-href=/sub/.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    for (final wasm in const <bool>[false, true]) {
      final mode = wasm ? 'Wasm' : 'JS';
      final build = await ctx.build(
        _deferredBuildOptions('v1', wasm: wasm, baseHref: '/sub/'),
      );
      result.builds.add(build.toJson());
      if (!build.succeeded) {
        result
            .step('$mode --base-href /sub/ build')
            .check('build succeeded', false, build.stderr.trim());
        continue;
      }
      final host = await ctx.host(HeaderPolicy.strict, basePath: '/sub/');
      final profile = ctx.freshProfile('${id}_$mode');
      try {
        await host.deployAtomic(build.outDir);
        final chrome = await ctx.chrome(profile);
        try {
          final bootStep = result.step('$mode cold boot at /sub/');
          final report = await loadAndCapture(
            bootStep,
            chrome,
            host,
            host.baseUri,
          );
          checkHealthyLoad(bootStep, chrome, report, expectedVersion: 'v1');
          _checkActiveRuntimeBoot(bootStep, chrome, wasm: wasm);

          await _triggerAndVerifyDeferred(
            result.step('$mode lib1 + lib2 under /sub/'),
            chrome,
            host,
            libName: 'lib1',
            expectedGreeting: 'hello from deferred_lib (v1)',
            wasm: wasm,
            expectedPathPrefix: '/sub/flutter_build/',
          );
          await _triggerAndVerifyDeferred(
            result.step('$mode lib2 under /sub/'),
            chrome,
            host,
            libName: 'lib2',
            expectedGreeting: 'hello from deferred_lib_two (v1)',
            wasm: wasm,
            expectedPathPrefix: '/sub/flutter_build/',
          );
        } finally {
          await chrome.close();
        }
      } finally {
        await host.stop();
      }
    }
  }
}

/// S11.staticAssets: live Chrome deferred loading when `--static-assets-url`
/// serves `flutter_build/<hash>/` and `assets/` from `/cdn/` while `index.html`
/// lives at `/`.
class DeferredStaticAssetsUrlScenario extends Scenario {
  @override
  String get id => 'S11.staticAssets';

  @override
  String get title =>
      'deferred loadLibrary() under --static-assets-url=/cdn/ (JS + Wasm)';

  @override
  String get description =>
      'Serves index.html at / and all build artifacts under /cdn/ via '
      'entrypointBaseUrl & assetBase, confirming deferred chunks resolve '
      'into /cdn/flutter_build/<hash>/.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    for (final wasm in const <bool>[false, true]) {
      final mode = wasm ? 'Wasm' : 'JS';
      final build = await ctx.build(
        _deferredBuildOptions(
          'v1',
          wasm: wasm,
          staticAssetsUrl: '/cdn/',
          customIndexHtml: _staticAssetsIndexHtml,
          customBootstrapJs: _staticAssetsBootstrapJs,
        ),
      );
      result.builds.add(build.toJson());
      if (!build.succeeded) {
        result
            .step('$mode --static-assets-url build')
            .check('build succeeded', false, build.stderr.trim());
        continue;
      }
      final host = await ctx.host(HeaderPolicy.strict);
      final profile = ctx.freshProfile('${id}_$mode');
      try {
        await host.deployPartial(build.outDir, (rel) => rel == 'index.html');
        await host.deployUnderPrefix(
          build.outDir,
          'cdn',
          include: (rel) => rel != 'index.html',
        );
        final chrome = await ctx.chrome(profile);
        try {
          final bootStep = result.step(
            '$mode cold boot at / with assets at /cdn/',
          );
          final report = await loadAndCapture(
            bootStep,
            chrome,
            host,
            host.baseUri,
          );
          checkHealthyLoad(bootStep, chrome, report, expectedVersion: 'v1');
          _checkActiveRuntimeBoot(bootStep, chrome, wasm: wasm);

          await _triggerAndVerifyDeferred(
            result.step('$mode lib1 resolves under /cdn/flutter_build/'),
            chrome,
            host,
            libName: 'lib1',
            expectedGreeting: 'hello from deferred_lib (v1)',
            wasm: wasm,
            expectedPathPrefix: '/cdn/flutter_build/',
          );
          await _triggerAndVerifyDeferred(
            result.step('$mode lib2 resolves under /cdn/flutter_build/'),
            chrome,
            host,
            libName: 'lib2',
            expectedGreeting: 'hello from deferred_lib_two (v1)',
            wasm: wasm,
            expectedPathPrefix: '/cdn/flutter_build/',
          );
        } finally {
          await chrome.close();
        }
      } finally {
        await host.stop();
      }
    }
  }
}

/// S11.overlay: overlay deploy keeps `flutter_build/<v1-hash>/` alongside
/// `flutter_build/<v2-hash>/` so an open v1 tab calling `loadLibrary()` after
/// v2 deploys gets coherent v1 deferred code with zero skew.
class DeferredOverlayDeployScenario extends Scenario {
  @override
  String get id => 'S11.overlay';

  @override
  String get title =>
      'overlay deploy keeps v1 + v2 flutter_build/ side-by-side (JS + Wasm)';

  @override
  String get description =>
      'Tab opens on v1, loads lib1; v2 overlays without deleting v1; '
      'open v1 tab loads lib2 (gets v1 chunk, zero skew); new tab loads v2.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    for (final wasm in const <bool>[false, true]) {
      final mode = wasm ? 'Wasm' : 'JS';
      final v1 = await ctx.build(_deferredBuildOptions('v1', wasm: wasm));
      final v2 = await ctx.build(_deferredBuildOptions('v2', wasm: wasm));
      result.builds.addAll([v1.toJson(), v2.toJson()]);
      if (!v1.succeeded || !v2.succeeded) {
        result
            .step('$mode overlay builds')
            .check(
              'v1 and v2 builds succeeded',
              false,
              '${v1.stderr}\n${v2.stderr}',
            );
        continue;
      }

      final v1Hash = _targetBuildHash(v1, wasm: wasm);
      final v2Hash = _targetBuildHash(v2, wasm: wasm);
      final host = await ctx.host(HeaderPolicy.firebaseRules);
      final profile = ctx.freshProfile('${id}_$mode');
      try {
        await host.deployAtomic(v1.outDir);
        final chrome = await ctx.chrome(profile);
        try {
          final step1 = result.step('$mode tab on v1 loads lib1');
          final report1 = await loadAndCapture(
            step1,
            chrome,
            host,
            host.baseUri,
          );
          checkHealthyLoad(step1, chrome, report1, expectedVersion: 'v1');
          _checkActiveRuntimeBoot(step1, chrome, wasm: wasm);
          await _triggerAndVerifyDeferred(
            step1,
            chrome,
            host,
            libName: 'lib1',
            expectedGreeting: 'hello from deferred_lib (v1)',
            wasm: wasm,
            expectedPathPrefix: '/flutter_build/$v1Hash/',
          );

          await host.deployOverlay(v2.outDir);
          final overlayStep = result.step(
            '$mode open v1 tab loads lib2 after v2 overlay deploy',
          );
          final liveDirs = _listFlutterBuildSubdirs(host.liveDir);
          overlayStep.check(
            'v1 ($v1Hash) and v2 ($v2Hash) coexist in flutter_build/',
            v1Hash != null &&
                v2Hash != null &&
                v1Hash != v2Hash &&
                liveDirs.contains(v1Hash) &&
                liveDirs.contains(v2Hash),
            liveDirs.join(', '),
          );
          await _triggerAndVerifyDeferred(
            overlayStep,
            chrome,
            host,
            libName: 'lib2',
            expectedGreeting: 'hello from deferred_lib_two (v1)',
            wasm: wasm,
            expectedPathPrefix: '/flutter_build/$v1Hash/',
          );

          final v2Step = result.step(
            '$mode reload boots v2 and loads v2 chunks',
          );
          final report2 = await loadAndCapture(
            v2Step,
            chrome,
            host,
            host.baseUri,
          );
          checkHealthyLoad(v2Step, chrome, report2, expectedVersion: 'v2');
          await _triggerAndVerifyDeferred(
            v2Step,
            chrome,
            host,
            libName: 'lib1',
            expectedGreeting: 'hello from deferred_lib (v2)',
            wasm: wasm,
            expectedPathPrefix: '/flutter_build/$v2Hash/',
          );
          await _triggerAndVerifyDeferred(
            v2Step,
            chrome,
            host,
            libName: 'lib2',
            expectedGreeting: 'hello from deferred_lib_two (v2)',
            wasm: wasm,
            expectedPathPrefix: '/flutter_build/$v2Hash/',
          );
        } finally {
          await chrome.close();
        }
      } finally {
        await host.stop();
      }
    }
  }
}

/// S11.atomicSpa: verifies guarded SPA rewrite exclusions return real `404`
/// (not `200 text/html`) for missing `flutter_build/<old-hash>/...` paths, and
/// that an atomic deploy purging v1 fails `loadLibrary()` cleanly with a
/// catchable error.
class DeferredAtomicSpaScenario extends Scenario {
  @override
  String get id => 'S11.atomicSpa';

  @override
  String get title =>
      'atomic deploy + guarded SPA rewrite 404 for missing flutter_build/';

  @override
  String get description =>
      'Verifies SPA client routes rewrite to index.html while missing '
      'flutter_build/<old-hash>/ chunks return real 404 and reject loadLibrary() '
      'cleanly in both JS and Wasm modes.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    for (final wasm in const <bool>[false, true]) {
      await _runMode(ctx, result, wasm: wasm);
    }
  }

  Future<void> _runMode(
    ScenarioContext ctx,
    ScenarioResult result, {
    required bool wasm,
  }) async {
    final mode = wasm ? 'Wasm' : 'JS';
    final v1 = await ctx.build(_deferredBuildOptions('v1', wasm: wasm));
    final v2 = await ctx.build(_deferredBuildOptions('v2', wasm: wasm));
    result.builds.addAll([v1.toJson(), v2.toJson()]);
    if (!v1.succeeded || !v2.succeeded) {
      result
          .step('$mode atomic SPA builds')
          .check(
            'v1 and v2 builds succeeded',
            false,
            '${v1.stderr}\n${v2.stderr}',
          );
      return;
    }

    final v1Hash = _targetBuildHash(v1, wasm: wasm);
    final host = await ctx.host(
      HeaderPolicy.firebaseRules,
      spaRewrite: true,
      useFirebaseEmulator: ctx.useFirebaseEmulator,
    );
    try {
      await host.deployAtomic(v1.outDir);
      if (wasm) {
        await _verifyGuardedSpaRoutes(host, result);
      }
      await _verifyAtomicPurgeInChrome(
        ctx,
        result,
        host,
        v2,
        wasm: wasm,
        mode: mode,
        v1Hash: v1Hash,
      );
    } finally {
      await host.stop();
    }
  }

  static Future<void> _verifyGuardedSpaRoutes(
    HostingServer host,
    ScenarioResult result,
  ) async {
    final spaStep = result.step(
      'guarded SPA rewrite allows client routes & returns 404 for flutter_build/',
    );
    final clientRouteResp = await http.get(
      host.baseUri.resolve('some/client/route'),
    );
    final contentType = (clientRouteResp.headers['content-type'] ?? '')
        .toLowerCase();
    spaStep.check(
      '/some/client/route rewrites to 200 text/html',
      clientRouteResp.statusCode == 200 && contentType.contains('text/html'),
      'status=${clientRouteResp.statusCode} '
          'ct=${clientRouteResp.headers['content-type']}',
    );
    for (final missingPath in const <String>[
      'flutter_build/00000000/main.dart.wasm',
      'flutter_build/00000000/main.dart_module1.wasm',
      'flutter_build/00000000/main.dart.js_1.part.js',
    ]) {
      final resp = await http.get(host.baseUri.resolve(missingPath));
      spaStep.check(
        'missing $missingPath returns real 404 (not 200 text/html)',
        resp.statusCode == 404,
        'status=${resp.statusCode} ct=${resp.headers['content-type']}',
      );
    }
  }

  Future<void> _verifyAtomicPurgeInChrome(
    ScenarioContext ctx,
    ScenarioResult result,
    HostingServer host,
    BuildResult v2, {
    required bool wasm,
    required String mode,
    required String? v1Hash,
  }) async {
    final chrome = await ctx.chrome(ctx.freshProfile('${id}_$mode'));
    try {
      final openStep = result.step(
        '$mode v1 tab open -> atomic v2 purge -> lib2 fails cleanly with 404',
      );
      final report = await loadAndCapture(openStep, chrome, host, host.baseUri);
      checkHealthyLoad(openStep, chrome, report, expectedVersion: 'v1');
      _checkActiveRuntimeBoot(openStep, chrome, wasm: wasm);

      await host.deployAtomic(v2.outDir);
      chrome.resetObservations();
      host.log.clear();
      final lib2 = await chrome.triggerDeferredLoad('lib2');
      openStep.capture(chrome, host, lib2);
      openStep.check(
        'loadLibrary() failed cleanly without hanging (ok == false)',
        lib2 != null && lib2['ok'] == false,
        'result=$lib2',
      );
      _checkMissingV1Chunk404(openStep, chrome, v1Hash);
    } finally {
      await chrome.close();
    }
  }

  static void _checkMissingV1Chunk404(
    Step step,
    ChromeSession chrome,
    String? v1Hash,
  ) {
    final prefix = '/flutter_build/$v1Hash/';
    final deferred404s = chrome.requests
        .where((r) => r.path.contains(prefix) && r.status == 404)
        .toList();
    final deferred200Html = chrome.requests
        .where(
          (r) =>
              r.path.contains(prefix) &&
              r.status == 200 &&
              (r.mimeType ?? '').toLowerCase().contains('text/html'),
        )
        .toList();
    step.check(
      'missing v1 deferred chunk returned real 404 (never 200 text/html)',
      deferred404s.isNotEmpty && deferred200Html.isEmpty,
      '404s=${deferred404s.map((r) => r.path).toList()} '
          '200html=${deferred200Html.map((r) => r.path).toList()}',
    );
  }
}

/// S11.incremental: verifies incremental rebuild cleans stale
/// `flutter_build/<old-hash>/` directories (no empty dirs), identical rebuild
/// skips compilers cleanly, and `--no-web-content-hash` removes `flutter_build/`.
class DeferredIncrementalRebuildScenario extends Scenario {
  @override
  String get id => 'S11.incremental';

  @override
  String get title =>
      'incremental deferred rebuild cleanup & --no-web-content-hash toggle';

  @override
  String get description =>
      'Builds v1 deferred hashed -> identical no-op rebuild -> v2 incremental '
      'rebuild (stale flutter_build/<v1-hash>/ wiped) -> --no-web-content-hash '
      '(flutter_build/ removed completely).';

  static const Set<String> _volatileFiles = <String>{
    '.last_build_id',
    'flutter_bootstrap.js',
    'flutter_service_worker.js',
  };

  static final RegExp _flutterBuildDirSegment = RegExp(
    r'^flutter_build/[0-9a-f]{8}/',
  );

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final v1Opts = _deferredBuildOptions(
      'v1',
      wasm: true,
      expandWildcardAssets: true,
      extraArgs: const <String>['-v'],
    );
    final b1 = await ctx.builder.build(
      ctx.sdk,
      v1Opts,
      workspaceId: 's11_incr_deferred',
    );
    result.builds.add(b1.toJson());
    final step1 = result.step('v1 hashed deferred -> identical rebuild skips');
    step1.check('v1 build succeeded', b1.succeeded, b1.stderr.trim());
    if (!b1.succeeded) return;
    final v1Dirs = _listFlutterBuildSubdirs(b1.outDir);
    step1.check(
      'v1 has 2 flutter_build/<hash>/ directories',
      v1Dirs.length == 2,
      v1Dirs.join(', '),
    );

    final b2NoOp = await ctx.builder.build(
      ctx.sdk,
      v1Opts,
      incrementalFrom: b1,
    );
    result.builds.add(b2NoOp.toJson());
    _verifyNoOpRebuild(step1, b2NoOp);

    final b3IncrV2 = await ctx.builder.build(
      ctx.sdk,
      _deferredBuildOptions(
        'v2',
        wasm: true,
        expandWildcardAssets: true,
        extraArgs: const <String>['-v'],
      ),
      incrementalFrom: b2NoOp,
    );
    final freshV2 = await ctx.build(
      _deferredBuildOptions('v2', wasm: true, expandWildcardAssets: true),
    );
    result.builds.addAll([b3IncrV2.toJson(), freshV2.toJson()]);
    final step2 = result.step(
      'v1 -> v2 incremental rebuild wipes stale hashes',
    );
    _verifyIncrementalV2(step2, v1Dirs, b3IncrV2, freshV2);

    final b4Plain = await ctx.builder.build(
      ctx.sdk,
      _deferredBuildOptions(
        'v2',
        wasm: true,
        contentHash: false,
        sourceMaps: false,
        expandWildcardAssets: true,
      ),
      incrementalFrom: b3IncrV2,
    );
    result.builds.add(b4Plain.toJson());
    final step3 = result.step(
      '--no-web-content-hash removes flutter_build/ completely',
    );
    _verifyPlainToggle(step3, b4Plain);
  }

  static void _verifyNoOpRebuild(Step step, BuildResult build) {
    final logs = '${build.stdout}\n${build.stderr}';
    step.check(
      'identical rebuild skipped dart2js, dart2wasm & web_release_bundle',
      build.succeeded &&
          logs.contains('Skipping target: dart2js') &&
          logs.contains('Skipping target: dart2wasm') &&
          logs.contains('Skipping target: web_release_bundle'),
    );
  }

  static String _normalizeBuildDir(String rel) =>
      rel.replaceFirst(_flutterBuildDirSegment, 'flutter_build/<hash>/');

  static void _verifyIncrementalV2(
    Step step,
    List<String> v1Dirs,
    BuildResult incremental,
    BuildResult fresh,
  ) {
    step.check(
      'incremental v2 build succeeded',
      incremental.succeeded,
      incremental.stderr.trim(),
    );
    if (!incremental.succeeded || !fresh.succeeded) return;

    final v2Dirs = _listFlutterBuildSubdirs(incremental.outDir);
    final staleDirs = v1Dirs.where(v2Dirs.contains).toList();
    step.check(
      'stale flutter_build/<v1-hash>/ directories completely removed (no empty dirs)',
      v2Dirs.length == 2 && staleDirs.isEmpty,
      'v1=$v1Dirs v2=$v2Dirs',
    );

    final incrHashes = incremental.fileHashes();
    final cleanHashes = fresh.fileHashes();
    // dart2wasm embeds absolute file:///<srcDir>/... URIs in .wasm.map, so two
    // builds in different srcDirs legitimately produce different <wasm-hash>
    // directory names even when all runtime code bytes match.
    final incrFiles = _normalizedNonVolatileFiles(incrHashes.keys);
    final cleanFiles = _normalizedNonVolatileFiles(cleanHashes.keys);
    final extra = incrFiles.difference(cleanFiles).toList()..sort();
    final missing = cleanFiles.difference(incrFiles).toList()..sort();
    step.check(
      'incremental v2 output matches clean v2 file set (no extra or missing files)',
      extra.isEmpty && missing.isEmpty,
      'extra=${extra.take(5).join(', ')} missing=${missing.take(5).join(', ')}',
    );
    _verifyRuntimeBytesMatch(step, incrHashes, cleanHashes);
  }

  static Set<String> _normalizedNonVolatileFiles(Iterable<String> files) =>
      files
          .where((f) => !_volatileFiles.contains(f))
          .map(_normalizeBuildDir)
          .toSet();

  static void _verifyRuntimeBytesMatch(
    Step step,
    Map<String, String> incrHashes,
    Map<String, String> cleanHashes,
  ) {
    final incrRuntime = _extractNormalizedRuntimeHashes(incrHashes);
    final cleanRuntime = _extractNormalizedRuntimeHashes(cleanHashes);
    final diffs = <String>[
      for (final key in <String>{...incrRuntime.keys, ...cleanRuntime.keys})
        if (incrRuntime[key] != cleanRuntime[key]) key,
    ]..sort();
    step.check(
      'incremental v2 compiled JS/Wasm runtime bytes match clean v2 build',
      incrRuntime.isNotEmpty && diffs.isEmpty,
      diffs.join(', '),
    );
  }

  static Map<String, String> _extractNormalizedRuntimeHashes(
    Map<String, String> hashes,
  ) => <String, String>{
    for (final entry in hashes.entries)
      if (entry.key.startsWith('flutter_build/') && !entry.key.endsWith('.map'))
        _normalizeBuildDir(entry.key): entry.value,
  };

  static void _verifyPlainToggle(Step step, BuildResult plain) {
    step.check('plain build succeeded', plain.succeeded, plain.stderr.trim());
    if (!plain.succeeded) return;
    final fbDir = Directory(p.join(plain.outDir.path, 'flutter_build'));
    step.check(
      'flutter_build/ directory is completely removed',
      !fbDir.existsSync(),
      fbDir.existsSync()
          ? _listFlutterBuildSubdirs(plain.outDir).join(', ')
          : '',
    );
    final plainFiles = plain.fileHashes().keys.toSet();
    final hasPlainParts = plainFiles.any(
      (f) => !f.contains('/') && f.endsWith('.part.js'),
    );
    final hasPlainModules = plainFiles.any(
      (f) => !f.contains('/') && f.contains('_module') && f.endsWith('.wasm'),
    );
    step.check(
      'unhashed deferred JS + Wasm outputs exist at root and precache_manifest.json is removed',
      plainFiles.contains('main.dart.js') &&
          hasPlainParts &&
          plainFiles.contains('main.dart.wasm') &&
          hasPlainModules &&
          plainFiles.contains('main.dart.mjs') &&
          !plainFiles.contains('precache_manifest.json'),
      plainFiles
          .where(
            (f) => f.startsWith('main.dart') || f == 'precache_manifest.json',
          )
          .join(', '),
    );
  }
}

String? _targetBuildHash(BuildResult build, {required bool wasm}) {
  final bootstrap = File(p.join(build.outDir.path, 'flutter_bootstrap.js'))
      .readAsStringSync();
  final paths = _extractBuildPaths(_parseBuildConfig(bootstrap));
  final target = wasm ? paths.wasmPath : paths.jsPath;
  return target != null ? flutterBuildHashOf(target) : null;
}

void _checkActiveRuntimeBoot(
  Step step,
  ChromeSession chrome, {
  required bool wasm,
}) {
  if (wasm) {
    final loadedWasm = chrome.requests.any(
      (r) =>
          r.path.contains('/flutter_build/') &&
          r.path.endsWith('/main.dart.wasm') &&
          r.status == 200,
    );
    final loadedMjs = chrome.requests.any(
      (r) =>
          r.path.contains('/flutter_build/') &&
          r.path.endsWith('/main.dart.mjs') &&
          r.status == 200,
    );
    step.check(
      'Chrome booted Wasm runtime from flutter_build/<wasm-hash>/main.dart.{wasm,mjs}',
      loadedWasm && loadedMjs,
      requestSources(chrome),
    );
  } else {
    final loadedJs = chrome.requests.any(
      (r) =>
          r.path.contains('/flutter_build/') &&
          r.path.endsWith('/main.dart.js') &&
          r.status == 200,
    );
    step.check(
      'Chrome booted JS runtime from flutter_build/<js-hash>/main.dart.js',
      loadedJs,
      requestSources(chrome),
    );
  }
}

void _checkNoEagerDeferredFetch(
  Step step,
  ChromeSession chrome, {
  required bool wasm,
}) {
  final eagerChunks = chrome.requests
      .where(
        (r) => wasm
            ? r.path.contains('_module') && r.path.endsWith('.wasm')
            : r.path.endsWith('.part.js'),
      )
      .map((r) => r.path)
      .toList();
  step.check(
    'deferred chunks are not fetched eagerly during cold boot',
    eagerChunks.isEmpty,
    eagerChunks.join(', '),
  );
}

Future<void> _checkChromeWasmSourceMap(Step step, ChromeSession chrome) async {
  final wasmScript = chrome.parsedScripts
      .where(
        (s) =>
            s.path.contains('/flutter_build/') &&
            s.path.endsWith('/main.dart.wasm'),
      )
      .firstOrNull;
  step.check(
    'Chrome Debugger.scriptParsed reports sourceMapURL=main.dart.wasm.map for flutter_build/<wasm-hash>/main.dart.wasm',
    wasmScript?.sourceMapUrl == 'main.dart.wasm.map',
    'wasmScript=${wasmScript?.toJson()}',
  );
  if (wasmScript?.sourceMapUrl == null) return;
  final resolved = Uri.parse(wasmScript!.url)
      .resolve(wasmScript.sourceMapUrl!)
      .toString();
  final resp = await http.get(Uri.parse(resolved));
  step.check(
    'resolved Wasm source map ($resolved) returns 200 OK Source Map v3',
    resp.statusCode == 200 && _isValidSourceMapV3(resp.body),
    'status=${resp.statusCode}',
  );
}

Future<void> _triggerAndVerifyDeferred(
  Step step,
  ChromeSession chrome,
  HostingServer host, {
  required String libName,
  required String expectedGreeting,
  required bool wasm,
  required String expectedPathPrefix,
}) async {
  chrome.resetObservations();
  host.log.clear();
  final res = await chrome.triggerDeferredLoad(libName);
  await chrome.settle(const Duration(milliseconds: 300));
  step.capture(chrome, host, res);

  step.check(
    '$libName loadLibrary() succeeded with greeting "$expectedGreeting"',
    res != null && res['ok'] == true && res['greeting'] == expectedGreeting,
    'result=$res',
  );

  final chunkRequests = chrome.requests
      .where(
        (r) =>
            r.path.startsWith(expectedPathPrefix) &&
            (wasm
                ? r.path.contains('_module') && r.path.endsWith('.wasm')
                : r.path.endsWith('.part.js')),
      )
      .toList();
  step.check(
    '$libName fetched deferred ${wasm ? '_moduleN.wasm' : '.part.js'} (200 OK, immutable) from $expectedPathPrefix',
    chunkRequests.isNotEmpty &&
        chunkRequests.every(
          (r) =>
              r.status == 200 && (r.cacheControl ?? '').contains('immutable'),
        ),
    chunkRequests
        .map((r) => '${r.path}:${r.status}:${r.cacheControl}')
        .join(', '),
  );
  final bad = chrome.requests
      .where((r) => r.failure != null || (r.status ?? 0) >= 400)
      .toList();
  step.check(
    '$libName had no failed requests or console errors',
    bad.isEmpty && chrome.consoleErrors.isEmpty,
    'failed=${failedRequestsSummary(chrome)} '
        'console=${chrome.consoleErrors.take(4).join(' | ')}',
  );
}
