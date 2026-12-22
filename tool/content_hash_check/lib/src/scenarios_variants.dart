import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

import 'builder.dart';
import 'chrome.dart';
import 'entrypoints.dart';
import 'hosting.dart';
import 'scenario.dart';
import 'scenarios_deferred.dart';
import 'scenarios_flag_toggle.dart';

/// Build-variant and Phase 3 scenarios (S7–S16).
List<Scenario> variantScenarios() => <Scenario>[
  VariantUpgradeScenario(
    'S7',
    'wasm build (flutter_build/<hash>/ or main.dart.<hash>.wasm/.mjs)',
    const BuildOptions(version: 'v1', wasm: true),
    const BuildOptions(version: 'v2', wasm: true),
  ),
  VariantUpgradeScenario(
    'S8',
    'base-href /app/',
    const BuildOptions(version: 'v1', baseHref: '/app/'),
    const BuildOptions(version: 'v2', baseHref: '/app/'),
    basePath: '/app/',
  ),
  VariantUpgradeScenario(
    'S9',
    '--pwa-strategy none (no service worker at all)',
    const BuildOptions(version: 'v1', pwaStrategy: 'none'),
    const BuildOptions(version: 'v2', pwaStrategy: 'none'),
    expectNoServiceWorker: true,
  ),
  CustomIndexScenario(),
  ...deferredScenarios(),
  PrecacheManifestScenario(),
  IncrementalRebuildScenario(),
  TwoTabScenario(),
  CacheCheckDogfoodScenario(),
  ContentHashFlagToggleScenario(),
];

/// Generic warm upgrade under strict headers for a build variant.
class VariantUpgradeScenario extends Scenario {
  VariantUpgradeScenario(
    this.id,
    this.title,
    this.v1,
    this.v2, {
    this.basePath = '/',
    this.expectNoServiceWorker = false,
  });

  @override
  final String id;
  @override
  final String title;
  final BuildOptions v1;
  final BuildOptions v2;
  final String basePath;
  final bool expectNoServiceWorker;

  @override
  String get description =>
      'v1 first visit, atomic v2 deploy, warm second visit; strict headers.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final b1 = await ctx.build(v1);
    final b2 = await ctx.build(v2);
    result.builds.addAll([b1.toJson(), b2.toJson()]);
    if (!b1.succeeded || !b2.succeeded) {
      result.error = 'build failed: ${b1.stderr}\n${b2.stderr}';
      return;
    }
    final effectivePolicy = ctx.useFirebaseEmulator
        ? HeaderPolicy.firebaseRules
        : HeaderPolicy.strict;
    final host = await ctx.host(
      effectivePolicy,
      basePath: basePath,
      useFirebaseEmulator:
          ctx.useFirebaseEmulator &&
          effectivePolicy == HeaderPolicy.firebaseRules,
    );
    final profile = ctx.freshProfile(id);
    try {
      await host.deployAtomic(b1.outDir);
      var chrome = await ctx.chrome(profile);
      var step = result.step('first visit (v1)');
      var report = await loadAndCapture(step, chrome, host, host.baseUri);
      checkHealthyLoad(step, chrome, report, expectedVersion: 'v1');
      step.notes.add('entrypoints: ${b1.entrypoints().join(', ')}');
      step.notes.add(requestSources(chrome));
      if (expectNoServiceWorker) {
        await chrome.settle();
        step.check(
          'no service worker registered',
          chrome.serviceWorkers.isEmpty,
          chrome.serviceWorkerEvents.join(' | '),
        );
      }
      await chrome.close();

      await host.deployAtomic(b2.outDir);
      chrome = await ctx.chrome(profile);
      step = result.step('second visit after v2 deploy');
      report = await loadAndCapture(step, chrome, host, host.baseUri);
      checkHealthyLoad(step, chrome, report, expectedVersion: 'v2');
      step.notes.add(requestSources(chrome));
      await chrome.close();
    } finally {
      await host.stop();
    }
  }
}

/// S10: a hand-written `index.html` that still references `main.dart.js`
/// directly (the documented incompatibility). What does the user see, and
/// did the tool say anything?
class CustomIndexScenario extends Scenario {
  @override
  String get id => 'S10';
  @override
  String get title => 'custom index.html referencing main.dart.js directly';
  @override
  String get description =>
      'Build with --web-content-hash and a legacy index.html; check tool output and the resulting page.';

  static const String legacyIndex = '''
<!DOCTYPE html>
<html>
<head>
  <base href="\$FLUTTER_BASE_HREF">
  <meta charset="UTF-8">
  <title>legacy index</title>
</head>
<body>
  <script src="main.dart.js" type="application/javascript"></script>
</body>
</html>
''';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final b = await ctx.build(
      const BuildOptions(version: 'v1', customIndexHtml: legacyIndex),
    );
    result.builds.add(b.toJson());
    final step = result.step('build');
    // The documented incompatibility must be a hard, explained error rather
    // than a build that ships a blank page.
    step.check(
      'tool refuses to build',
      !b.succeeded,
      b.succeeded
          ? 'built: ${b.entrypoints().join(', ')}'
          : 'exit ${b.exitCode}',
    );
    final message = '${b.stdout}\n${b.stderr}';
    step.check(
      'error names main.dart.js and the fix',
      RegExp(r'main\.dart\.js').hasMatch(message) &&
          RegExp(r'flutter_bootstrap\.js|flutter create').hasMatch(message),
      message
          .trim()
          .split('\n')
          .where((l) => l.contains('main.dart.js'))
          .take(2)
          .join(' / '),
    );
    if (!b.succeeded) {
      final bBadBootstrap = await ctx.build(
        const BuildOptions(
          version: 'v1',
          customBootstrapJs: '_flutter.loader.load();',
        ),
      );
      result.builds.add(bBadBootstrap.toJson());
      final stepBootstrap = result.step(
        'custom flutter_bootstrap.js missing {{flutter_build_config}}',
      );
      stepBootstrap.check(
        'tool refuses custom bootstrap without {{flutter_build_config}}',
        !bBadBootstrap.succeeded,
        bBadBootstrap.succeeded
            ? 'unexpectedly built'
            : 'exit ${bBadBootstrap.exitCode}',
      );
      final bootstrapMsg = '${bBadBootstrap.stdout}\n${bBadBootstrap.stderr}';
      stepBootstrap.check(
        'error names flutter_bootstrap.js and {{flutter_build_config}}',
        bootstrapMsg.contains('flutter_bootstrap.js') &&
            bootstrapMsg.contains('{{flutter_build_config}}'),
        bootstrapMsg.trim().split('\n').first,
      );

      const commentedIndex = '''
<!DOCTYPE html>
<html>
<head>
  <base href="\$FLUTTER_BASE_HREF">
  <meta charset="UTF-8">
  <title>Kevin's commented legacy index</title>
</head>
<body>
  <!-- <script src='main.dart.js'></script> -->
  <!-- _flutter.buildConfig is injected below -->
  <script>{{flutter_bootstrap_js}}</script>
</body>
</html>
''';
      final bCommented = await ctx.build(
        const BuildOptions(version: 'v1', customIndexHtml: commentedIndex),
      );
      result.builds.add(bCommented.toJson());
      final stepCommented = result.step(
        'index.html with commented-out main.dart.js and {{flutter_bootstrap_js}}',
      );
      stepCommented.check(
        'build succeeds when main.dart.js is inside an HTML comment',
        bCommented.succeeded,
        bCommented.stderr.trim(),
      );
      return;
    }
    // If it ever builds, show what a user would get.

    final host = await ctx.host(HeaderPolicy.strict);
    final profile = ctx.freshProfile(id);
    try {
      await host.deployAtomic(b.outDir);
      final chrome = await ctx.chrome(profile);
      final load = result.step('load the page');
      final report = await loadAndCapture(
        load,
        chrome,
        host,
        host.baseUri,
        timeout: const Duration(seconds: 15),
      );
      load.check(
        'app booted',
        report != null,
        report == null ? 'blank page' : 'version ${report['version']}',
      );
      load.notes.add(requestSources(chrome));
      load.notes.add('live entrypoints: ${b.entrypoints().join(', ')}');
      await chrome.close();
    } finally {
      await host.stop();
    }
  }
}

/// S12: Phase 3's `precache_manifest.json` must describe reality (including
/// `--wasm --source-maps` builds where `sourceMappingURL` is rewritten or
/// hosted under `flutter_build/<hash>/`).
class PrecacheManifestScenario extends Scenario {
  @override
  String get id => 'S12';
  @override
  String get title => 'precache_manifest.json vs the actual build output';
  @override
  String get description =>
      'Every entry resolves, hash+size match the bytes, urlHashed is right (including with --wasm --source-maps), sourceMappingURL targets resolve, and every runtime file is listed.';

  static const Set<String> _expectedExcluded = {
    'flutter_service_worker.js',
    'precache_manifest.json',
  };

  static final RegExp _hashedFilenameRegex = RegExp(r'\.[0-9a-f]{8}(\.|$)');
  static final RegExp _sourceMapDirectiveRegex = RegExp(
    r'//[#@]\s*sourceMappingURL=(\S+)\s*$',
    multiLine: true,
  );

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final b = await ctx.build(
      const BuildOptions(version: 'v1', wasm: true, sourceMaps: true),
    );
    result.builds.add(b.toJson());
    if (!b.succeeded) {
      result.error = 'build failed';
      return;
    }
    final manifestFile = File(p.join(b.outDir.path, 'precache_manifest.json'));
    final step = result.step('manifest');
    if (!manifestFile.existsSync()) {
      step.notes.add(
        'no precache_manifest.json in this SDK (expected on master; Phase 3 adds it)',
      );
      return;
    }
    final manifest =
        json.decode(manifestFile.readAsStringSync()) as Map<String, Object?>;
    final entries = (manifest['entries'] as List<Object?>)
        .cast<Map<String, Object?>>();
    step.check('version is 1', manifest['version'] == 1);
    final urls = entries.map((e) => e['url'] as String).toList();
    step.check(
      'sorted by url',
      urls.join('\n') == ([...urls]..sort()).join('\n'),
    );

    final host = await ctx.host(HeaderPolicy.strict);
    try {
      await host.deployAtomic(b.outDir);
      final mismatches = <String>[];
      final badUrlHashed = <String>[];
      final badSourceMaps = <String>[];
      for (final e in entries) {
        await _verifyManifestEntry(
          host.baseUri,
          e,
          mismatches,
          badUrlHashed,
          badSourceMaps,
        );
      }
      step.check(
        'every entry resolves with matching hash and size',
        mismatches.isEmpty,
        mismatches.take(6).join(' | '),
      );
      step.check(
        'urlHashed is accurate and all entrypoints/assets match their filename hash',
        badUrlHashed.isEmpty,
        badUrlHashed.take(6).join(' | '),
      );
      step.check(
        'every compiled JS/MJS entrypoint has a content-hashed sourceMappingURL that resolves (200 OK)',
        badSourceMaps.isEmpty,
        badSourceMaps.take(6).join(' | '),
      );
      await _verifyWasmSourceMap(host.baseUri, urls, step);

      final live = host
          .liveFiles()
          .map((f) => p.posix.joinAll(p.split(f)))
          .where(_isIncludedRuntimeFile)
          .toSet();
      final missing = live.difference(urls.toSet());
      step.check(
        'every runtime file is listed',
        missing.isEmpty,
        'missing: ${missing.take(8).join(', ')}',
      );
      step.notes.add(
        '${entries.length} entries; hashed: ${entries.where((e) => e['urlHashed'] == true).length}',
      );

      await _verifyChromeSourceMaps(ctx, result, host, urls);
    } finally {
      await host.stop();
    }
  }

  static Future<void> _verifyWasmSourceMap(
    Uri baseUri,
    List<String> urls,
    Step step,
  ) async {
    final mainWasmUrl = urls.firstWhere(
      (u) => isMainEntrypoint(u) && u.endsWith('.wasm'),
      orElse: () => 'main.dart.wasm',
    );
    final isDesignB = isFlutterBuildHashedPath(mainWasmUrl);
    final wasmMapUri = baseUri
        .resolve(mainWasmUrl)
        .resolve('main.dart.wasm.map');
    final wasmMapResp = await http.get(wasmMapUri);
    final validWasmMap =
        wasmMapResp.statusCode == 200 &&
        _isValidSourceMapV3Json(wasmMapResp.body);
    step.check(
      'main.dart.wasm.map resolves (200 OK) with valid Source Map v3 JSON',
      validWasmMap,
      'url=$wasmMapUri status=${wasmMapResp.statusCode}',
    );
    if (isDesignB) {
      final rootWasmMapResp = await http.get(
        baseUri.resolve('main.dart.wasm.map'),
      );
      step.check(
        'no unhashed root main.dart.wasm.map on Design B build',
        rootWasmMapResp.statusCode == 404,
        'status=${rootWasmMapResp.statusCode}',
      );
    }
  }

  static Future<void> _verifyChromeSourceMaps(
    ScenarioContext ctx,
    ScenarioResult result,
    HostingServer host,
    List<String> urls,
  ) async {
    final chromeStep = result.step(
      'chrome Debugger.scriptParsed source maps (Wasm + JS)',
    );
    final chrome = await ctx.chrome(ctx.freshProfile('S12'));
    try {
      final report = await loadAndCapture(
        chromeStep,
        chrome,
        host,
        host.baseUri,
      );
      checkHealthyLoad(chromeStep, chrome, report, expectedVersion: 'v1');

      final mainJsUrl = urls.firstWhere(
        (u) => isMainEntrypoint(u, jsOnly: true),
        orElse: () => '',
      );
      final isDesignB = isFlutterBuildHashedPath(mainJsUrl);
      if (mainJsUrl.isNotEmpty) {
        await chrome.evaluate('''
new Promise((resolve) => {
  const s = document.createElement('script');
  s.src = ${json.encode(mainJsUrl)};
  s.onload = () => resolve(true);
  s.onerror = () => resolve(false);
  document.head.appendChild(s);
})
''');
      }

      final wasmScript = chrome.parsedScripts
          .where(
            (s) => s.path.endsWith('.wasm') && s.path.contains('main.dart'),
          )
          .firstOrNull;
      chromeStep.check(
        'Chrome Debugger.scriptParsed reports sourceMapURL for main.dart.wasm',
        wasmScript?.sourceMapUrl == 'main.dart.wasm.map',
        'wasmScript=${wasmScript?.toJson()}',
      );
      if (wasmScript?.sourceMapUrl != null) {
        final resolvedWasmMap = Uri.parse(wasmScript!.url)
            .resolve(wasmScript.sourceMapUrl!)
            .toString();
        final wasmMapOk = await _chromeFetchSourceMapV3(
          chrome,
          resolvedWasmMap,
        );
        chromeStep.check(
          'Chrome fetches and parses main.dart.wasm.map (200 OK, Source Map v3)',
          wasmMapOk,
          resolvedWasmMap,
        );
      }

      final jsScript = chrome.parsedScripts
          .where((s) => s.path.endsWith('.js') && s.path.contains('main.dart'))
          .firstOrNull;
      final jsMapUrl = jsScript?.sourceMapUrl ?? '';
      final resolvedJsMap = (jsScript != null && jsMapUrl.isNotEmpty)
          ? Uri.parse(jsScript.url).resolve(jsMapUrl).toString()
          : '';
      chromeStep.check(
        'Chrome Debugger.scriptParsed reports content-hashed sourceMapURL for main.dart.js',
        jsMapUrl.isNotEmpty &&
            (isDesignB
                ? resolvedJsMap.contains('/flutter_build/')
                : _hashedFilenameRegex.hasMatch(jsMapUrl)),
        'jsScript=${jsScript?.toJson()} resolved=$resolvedJsMap',
      );
      if (resolvedJsMap.isNotEmpty) {
        final jsMapOk = await _chromeFetchSourceMapV3(chrome, resolvedJsMap);
        chromeStep.check(
          'Chrome fetches and parses JS source map (200 OK, Source Map v3)',
          jsMapOk,
          resolvedJsMap,
        );
      }
    } finally {
      await chrome.close();
    }
  }

  static Future<bool> _chromeFetchSourceMapV3(
    ChromeSession chrome,
    String mapUrl,
  ) async {
    final res = await chrome.evaluate('''
fetch(${json.encode(mapUrl)}).then(async (r) => {
  if (r.status !== 200) return false;
  const data = await r.json();
  return data && data.version === 3 && Array.isArray(data.sources) && data.sources.length > 0 && typeof data.mappings === 'string' && data.mappings.length > 0;
}).catch(() => false)
''');
    return res == true;
  }

  static bool _isValidSourceMapV3Json(String body) {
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

  static bool _isIncludedRuntimeFile(String f) =>
      !f.startsWith('canvaskit/') &&
      !f.startsWith('.') &&
      !f.endsWith('.map') &&
      !f.endsWith('.symbols') &&
      !f.endsWith('.info.json') &&
      !_expectedExcluded.contains(f);

  static Future<void> _verifyManifestEntry(
    Uri baseUri,
    Map<String, Object?> e,
    List<String> mismatches,
    List<String> badUrlHashed,
    List<String> badSourceMaps,
  ) async {
    final url = e['url'] as String;
    final resp = await http.get(baseUri.resolve(Uri.encodeFull(url)));
    if (resp.statusCode != 200) {
      mismatches.add('$url → ${resp.statusCode}');
      return;
    }
    final hash = sha256.convert(resp.bodyBytes).toString().substring(0, 8);
    if (hash != e['hash'] || resp.bodyBytes.length != e['size']) {
      mismatches.add(
        '$url hash ${e['hash']}≠$hash or size ${e['size']}≠${resp.bodyBytes.length}',
      );
    }
    final base = p.posix.basename(url);
    if (!_isUrlHashedValid(url, base, hash, e['urlHashed'])) {
      badUrlHashed.add(
        '$url (hash=${e['hash']}, actual=$hash, urlHashed=${e['urlHashed']})',
      );
    }
    await _verifySourceMapDirective(
      baseUri,
      url,
      base,
      resp.body,
      badSourceMaps,
    );
  }

  static bool _isUrlHashedValid(
    String url,
    String base,
    String hash,
    Object? urlHashed,
  ) {
    if (isFlutterBuildHashedPath(url)) {
      return urlHashed == true;
    }
    final actuallyHashed = base.contains('.$hash.') || base.endsWith('.$hash');
    final shouldBeHashed =
        _hashedFilenameRegex.hasMatch(base) ||
        url.startsWith('main.dart.') ||
        url.startsWith('assets/');
    if (actuallyHashed != (urlHashed == true)) return false;
    if (shouldBeHashed && (!actuallyHashed || urlHashed != true)) return false;
    return true;
  }

  static Future<void> _verifySourceMapDirective(
    Uri baseUri,
    String url,
    String base,
    String body,
    List<String> badSourceMaps,
  ) async {
    if (!base.startsWith('main.dart.') ||
        (!base.endsWith('.js') && !base.endsWith('.mjs'))) {
      return;
    }
    final mapMatch = _sourceMapDirectiveRegex.firstMatch(body);
    if (mapMatch == null) {
      if (base.endsWith('.js')) {
        badSourceMaps.add('$url missing sourceMappingURL');
      }
      return;
    }
    final mapUrl = mapMatch.group(1)!;
    if (!isFlutterBuildHashedPath(url) &&
        !_hashedFilenameRegex.hasMatch(mapUrl)) {
      badSourceMaps.add('$url -> $mapUrl (unhashed map URL)');
      return;
    }
    final mapResp = await http.get(
      baseUri.resolve(Uri.encodeFull(url)).resolve(mapUrl),
    );
    if (mapResp.statusCode != 200 || !_isValidSourceMapV3Json(mapResp.body)) {
      badSourceMaps.add('$url -> $mapUrl (${mapResp.statusCode})');
    }
  }
}

/// S13: build v1 then v2 in the same project directory (what developers do):
/// does the v2 output still contain v1's hashed files?
class IncrementalRebuildScenario extends Scenario {
  @override
  String get id => 'S13';
  @override
  String get title => 'incremental rebuild leaves no stale hashed files';
  @override
  String get description =>
      'Build incr1 then incr2 in the same directory; the output must equal a fresh incr2 build.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final v1 = await ctx.build(const BuildOptions(version: 'incr1'));
    if (!v1.succeeded) {
      result.error = 'v1 build failed';
      return;
    }
    final incremental = await ctx.builder.build(
      ctx.sdk,
      const BuildOptions(version: 'incr2'),
      incrementalFrom: v1,
    );
    final fresh = await ctx.build(const BuildOptions(version: 'incr2'));
    result.builds.addAll([v1.toJson(), incremental.toJson(), fresh.toJson()]);
    final step = result.step('compare incremental incr2 with a fresh incr2');
    step.check(
      'incremental build succeeded',
      incremental.succeeded,
      incremental.stderr.trim(),
    );
    step.check('fresh build succeeded', fresh.succeeded, fresh.stderr.trim());
    if (!incremental.succeeded || !fresh.succeeded) return;
    // Unchanged assets legitimately keep their hash; what must not happen is
    // a file existing in the incremental output that a clean build lacks.
    final volatile = {
      '.last_build_id',
      'flutter_bootstrap.js',
      'flutter_service_worker.js',
    };
    final incr = incremental
        .fileHashes()
        .keys
        .where((f) => !volatile.contains(f))
        .toSet();
    final clean = fresh
        .fileHashes()
        .keys
        .where((f) => !volatile.contains(f))
        .toSet();
    final extra = incr.difference(clean).toList()..sort();
    final missing = clean.difference(incr).toList()..sort();
    step.check(
      'no extra files vs a clean build',
      extra.isEmpty,
      'stale: ${extra.take(8).join(', ')}',
    );
    step.check(
      'no missing files vs a clean build',
      missing.isEmpty,
      'missing: ${missing.take(8).join(', ')}',
    );
    step.notes.add(
      '${incr.length} files in incremental output, ${clean.length} in clean',
    );
  }
}

/// S14: two tabs on the same profile straddling a deploy.
class TwoTabScenario extends Scenario {
  @override
  String get id => 'S14';
  @override
  String get title => 'two tabs: one opened before the deploy, one after';
  @override
  String get description =>
      'Tab A on v1; deploy v2; tab B opens; tab A loads lazy assets.';

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final v1 = await ctx.build(const BuildOptions(version: 'v1'));
    final v2 = await ctx.build(const BuildOptions(version: 'v2'));
    result.builds.addAll([v1.toJson(), v2.toJson()]);
    if (!v1.succeeded || !v2.succeeded) {
      result.error = 'build failed';
      return;
    }
    final host = await ctx.host(HeaderPolicy.strict);
    final profile = ctx.freshProfile(id);
    try {
      await host.deployAtomic(v1.outDir);
      final tabA = await ctx.chrome(profile);
      var step = result.step('tab A on v1');
      var report = await loadAndCapture(step, tabA, host, host.baseUri);
      checkHealthyLoad(step, tabA, report, expectedVersion: 'v1');

      await host.deployAtomic(v2.outDir);
      final tabB = await tabA.openTab(host.baseUri.toString());
      step = result.step('tab B opened after v2 deploy');
      host.log.clear();
      report = await tabB.waitForAppReport();
      step.capture(tabB, host, report);
      checkHealthyLoad(step, tabB, report, expectedVersion: 'v2');
      step.notes.add(requestSources(tabB));

      step = result.step('tab A (still v1) loads lazy assets');
      tabA.resetObservations();
      host.log.clear();
      report = await tabA.triggerLazyLoad();
      step.capture(tabA, host, report);
      final lazy = (report?['lazyAssets'] as Map<String, Object?>?) ?? const {};
      final failed = lazy.entries
          .where((e) => (e.value as Map<String, Object?>)['ok'] != true)
          .map((e) => e.key)
          .toList();
      step.check('tab A lazy assets loaded', failed.isEmpty, failed.join(', '));
      final stampProbe =
          (lazy['lazy.resolved.deployStamp'] as Map<String, Object?>?)?['ok'] ==
              true
          ? lazy['lazy.resolved.deployStamp']
          : lazy['lazy.deployStamp'];
      final stamp = (stampProbe as Map<String, Object?>?)?['detail'];
      step.check(
        'tab A got v1 asset bytes',
        stamp == 'v1',
        'old code got assets stamped "$stamp"',
      );
      await tabA.close();
    } finally {
      await host.stop();
    }
  }
}

/// S15: does `flutter_web_audit check` flag each hosting policy the
/// way a user would need it to across both JS and Wasm builds?
class CacheCheckDogfoodScenario extends Scenario {
  @override
  String get id => 'S15';
  @override
  String get title =>
      'flutter_web_audit verdicts per hosting policy (JS + WASM)';
  @override
  String get description =>
      'Runs UrlChecker in-process against hashed JS and Wasm v1 deploys under every HeaderPolicy.';

  static const Set<HeaderPolicy> _shouldPass = <HeaderPolicy>{
    HeaderPolicy.strict,
    HeaderPolicy.firebaseRules,
  };

  @override
  Future<void> run(ScenarioContext ctx, ScenarioResult result) async {
    final BuildResult jsBuild = await ctx.build(
      const BuildOptions(
        version: 'v1',
        contentHash: true,
        wasm: false,
        sourceMaps: true,
      ),
    );
    final BuildResult wasmBuild = await ctx.build(
      const BuildOptions(
        version: 'v1',
        contentHash: true,
        wasm: true,
        sourceMaps: true,
      ),
    );
    result.builds.addAll([jsBuild.toJson(), wasmBuild.toJson()]);
    if (!jsBuild.succeeded || !wasmBuild.succeeded) {
      result.error = 'build failed';
      return;
    }

    await _verifyJsDeploy(ctx, result, jsBuild);
    await _verifyWasmDeploy(ctx, result, wasmBuild);
  }

  Future<void> _verifyJsDeploy(
    ScenarioContext ctx,
    ScenarioResult result,
    BuildResult jsBuild,
  ) async {
    final HostingServer host = await ctx.host(
      HeaderPolicy.firebaseRules,
      useFirebaseEmulator: ctx.useFirebaseEmulator,
    );
    try {
      await host.deployAtomic(jsBuild.outDir);
      final CheckReport warnReport = await UrlChecker(host.baseUri.toString())
          .analyze();
      final Step warnStep = result.step('JS deploy (requireWasm: true)');
      warnStep.check(
        'emits W-01 warning when Wasm is missing',
        warnReport.findings.any(
          (CheckFinding f) =>
              f.ruleId == FindingId.wasmBuildTarget &&
              f.severity == Severity.warn,
        ),
        warnReport.findings.map((CheckFinding f) => f.toString()).join(' | '),
      );
    } finally {
      await host.stop();
    }

    for (final HeaderPolicy policy in HeaderPolicy.values) {
      await _verifyPolicyWithBuild(
        ctx: ctx,
        result: result,
        build: jsBuild,
        policy: policy,
        requireWasm: false,
        labelPrefix: 'JS',
      );
    }
  }

  Future<void> _verifyWasmDeploy(
    ScenarioContext ctx,
    ScenarioResult result,
    BuildResult wasmBuild,
  ) async {
    for (final HeaderPolicy policy in HeaderPolicy.values) {
      await _verifyPolicyWithBuild(
        ctx: ctx,
        result: result,
        build: wasmBuild,
        policy: policy,
        requireWasm: true,
        labelPrefix: 'WASM',
      );
    }
  }

  Future<void> _verifyPolicyWithBuild({
    required ScenarioContext ctx,
    required ScenarioResult result,
    required BuildResult build,
    required HeaderPolicy policy,
    required bool requireWasm,
    required String labelPrefix,
  }) async {
    final HostingServer host = await ctx.host(
      policy,
      useFirebaseEmulator:
          ctx.useFirebaseEmulator && policy == HeaderPolicy.firebaseRules,
    );
    try {
      await host.deployAtomic(build.outDir);
      final CheckReport report = await UrlChecker(
        host.baseUri.toString(),
        requireWasm: requireWasm,
      ).analyze();
      final Step step = result.step('$labelPrefix policy ${policy.name}');
      final bool expectedPass = _shouldPass.contains(policy);
      final bool passed = !report.hasErrors && !report.hasWarnings;
      step.check(
        expectedPass
            ? 'checker passes a correct deploy'
            : 'checker flags the misconfiguration',
        passed == expectedPass,
        report.findings.map((CheckFinding f) => f.toString()).join(' | '),
      );
      if (requireWasm && policy == HeaderPolicy.firebaseRules) {
        final bool hasPrecacheManifest = File(
          p.join(build.outDir.path, 'precache_manifest.json'),
        ).existsSync();
        _checkExpectedRulesOk(
          step,
          report,
          hasPrecacheManifest: hasPrecacheManifest,
        );
      }
      step.notes.add(host.log.map((r) => '${r.path}:${r.status}').join(', '));
    } finally {
      await host.stop();
    }
  }

  void _checkExpectedRulesOk(
    Step step,
    CheckReport report, {
    required bool hasPrecacheManifest,
  }) {
    for (final FindingId ruleId in <FindingId>[
      FindingId.wasmBuildTarget,
      FindingId.wasmMimeType,
      FindingId.javascriptMimeType,
      FindingId.hashedAssetCacheHeader,
      FindingId.spaRewritePoisoning,
      FindingId.mutableAssetCacheHeader,
      FindingId.precacheManifestIntegrity,
    ]) {
      final bool hasOk = report.findings.any(
        (CheckFinding f) => f.ruleId == ruleId && f.severity == Severity.ok,
      );
      step.check(
        '${ruleId.code} is Severity.ok',
        hasOk,
        hasOk ? '' : 'missing ${ruleId.code} ok',
      );
    }
  }
}
