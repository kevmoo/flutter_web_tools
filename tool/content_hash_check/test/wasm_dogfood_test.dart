@TestOn('vm')
library;

import 'dart:io';

import 'package:content_hash_check/content_hash_check.dart';
import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

void _populateSyntheticDeploy(Directory dir, {required bool includeWasm}) {
  void writeFile(String rel, String content) {
    final File f = File(p.join(dir.path, rel));
    f.parent.createSync(recursive: true);
    f.writeAsStringSync(content);
  }

  writeFile('index.html', '<!DOCTYPE html><html><body>App v1</body></html>');
  if (includeWasm) {
    writeFile('flutter_bootstrap.js', '''
_flutter.buildConfig = {
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.5f77f974.wasm",
      "jsSupportRuntimePath": "main.dart.db41cfdb.mjs"
    },
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.785ea741.js"
    }
  ],
  "assetManifest": "AssetManifest.bin.10579154.json",
  "fontManifest": "FontManifest.e5f60718.json"
};
''');
    writeFile(
      'main.dart.5f77f974.wasm',
      '\x00asm\x01\x00\x00\x00${'w' * 2048}',
    );
    writeFile(
      'main.dart.db41cfdb.mjs',
      'export const instantiate = () => {}; // ${'m' * 2048}',
    );
  } else {
    writeFile('flutter_bootstrap.js', '''
_flutter.buildConfig = {
  "builds": [
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.785ea741.js"
    }
  ],
  "assetManifest": "AssetManifest.bin.10579154.json",
  "fontManifest": "FontManifest.e5f60718.json"
};
''');
  }
  writeFile('main.dart.785ea741.js', 'console.log("v1"); // ${'j' * 2048}');
  writeFile('assets/AssetManifest.bin.10579154.json', '{"assets":[]}');
  writeFile('assets/FontManifest.e5f60718.json', '[]');
  writeFile('precache_manifest.json', '''
{
  "version": 1,
  "entries": [
    {
      "url": "assets/AssetManifest.bin.10579154.json",
      "hash": "10579154",
      "size": 13,
      "urlHashed": true
    },
    {
      "url": "assets/FontManifest.e5f60718.json",
      "hash": "e5f60718",
      "size": 2,
      "urlHashed": true
    },${includeWasm ? '''
    {
      "url": "main.dart.5f77f974.wasm",
      "hash": "5f77f974",
      "size": 2056,
      "urlHashed": true
    },
    {
      "url": "main.dart.db41cfdb.mjs",
      "hash": "db41cfdb",
      "size": 2085,
      "urlHashed": true
    },''' : ''}
    {
      "url": "main.dart.785ea741.js",
      "hash": "785ea741",
      "size": 2069,
      "urlHashed": true
    }
  ]
}
''');
}

void main() {
  group('M-03: In-Process S15 Dual Dogfood (JS + WASM across all HeaderPolicy variants)', () {
    late Directory tempDir;

    setUp(() {
      tempDir = Directory.systemTemp.createTempSync('wasm_dogfood_test_');
    });

    tearDown(() {
      if (tempDir.existsSync()) {
        tempDir.deleteSync(recursive: true);
      }
    });

    test('JS-only deployment passes with requireWasm: false and warns W-01 with requireWasm: true', () async {
      final Directory jsDir = Directory(p.join(tempDir.path, 'js_only'))
        ..createSync(recursive: true);
      _populateSyntheticDeploy(jsDir, includeWasm: false);

      final HostingServer host = HostingServer(
        policy: HeaderPolicy.firebaseRules,
      );
      await host.start();
      try {
        await host.deployAtomic(jsDir);

        final CheckReport allowedJsReport = await UrlChecker(
          host.baseUri.toString(),
          requireWasm: false,
        ).analyze();
        expect(allowedJsReport.hasErrors, isFalse);
        expect(allowedJsReport.hasWarnings, isFalse);
        expect(
          allowedJsReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.wasmBuildTarget &&
                f.severity == Severity.ok,
          ),
          isTrue,
        );

        final CheckReport defaultWarnReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(defaultWarnReport.hasErrors, isFalse);
        expect(defaultWarnReport.hasWarnings, isTrue);
        expect(
          defaultWarnReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.wasmBuildTarget &&
                f.severity == Severity.warn,
          ),
          isTrue,
        );
      } finally {
        await host.stop();
      }
    });

    test('Wasm + JS deployment validates all HeaderPolicy variants accurately in-process', () async {
      final Directory wasmDir = Directory(p.join(tempDir.path, 'wasm_and_js'))
        ..createSync(recursive: true);
      _populateSyntheticDeploy(wasmDir, includeWasm: true);

      final HostingServer host = HostingServer(
        policy: HeaderPolicy.firebaseRules,
      );
      await host.start();
      try {
        await host.deployAtomic(wasmDir);

        // 1. HeaderPolicy.firebaseRules -> 0 errors, 0 warnings, W-01/M-01/M-02/F-03/F-05/F-07/F-08 ok
        host.policy = HeaderPolicy.firebaseRules;
        final CheckReport fbRulesReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(fbRulesReport.hasErrors, isFalse);
        expect(fbRulesReport.hasWarnings, isFalse);
        for (final FindingId ruleId in <FindingId>[
          FindingId.wasmBuildTarget,
          FindingId.wasmMimeType,
          FindingId.javascriptMimeType,
          FindingId.hashedAssetCacheHeader,
          FindingId.spaRewritePoisoning,
          FindingId.mutableAssetCacheHeader,
          FindingId.precacheManifestIntegrity,
        ]) {
          expect(
            fbRulesReport.findings.any(
              (CheckFinding f) =>
                  f.ruleId == ruleId && f.severity == Severity.ok,
            ),
            isTrue,
            reason:
                'Expected ${ruleId.code} to be Severity.ok under firebaseRules',
          );
        }

        // 2. HeaderPolicy.naiveLongCache -> F-01 error
        host.policy = HeaderPolicy.naiveLongCache;
        final CheckReport naiveLongReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(naiveLongReport.hasErrors, isTrue);
        expect(
          naiveLongReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.indexCacheHeader &&
                f.severity == Severity.error,
          ),
          isTrue,
        );

        // 3. HeaderPolicy.firebaseDefault -> F-03 error
        host.policy = HeaderPolicy.firebaseDefault;
        final CheckReport fbDefaultReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(fbDefaultReport.hasErrors, isTrue);
        expect(
          fbDefaultReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.hashedAssetCacheHeader &&
                f.severity == Severity.error,
          ),
          isTrue,
        );

        // 4. HeaderPolicy.spaFallbackTrap -> F-05 error on both .js and .wasm
        host.policy = HeaderPolicy.spaFallbackTrap;
        final CheckReport spaTrapReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(spaTrapReport.hasErrors, isTrue);
        expect(
          spaTrapReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.spaRewritePoisoning &&
                f.path == 'main.dart.00000000.js' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );
        expect(
          spaTrapReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.spaRewritePoisoning &&
                f.path == 'main.dart.00000000.wasm' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );

        // 5. HeaderPolicy.immutable404Trap -> F-06 error on both .js and .wasm
        host.policy = HeaderPolicy.immutable404Trap;
        final CheckReport trap404Report = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(trap404Report.hasErrors, isTrue);
        expect(
          trap404Report.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.negativeCache404 &&
                f.path == 'main.dart.00000000.js' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );
        expect(
          trap404Report.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.negativeCache404 &&
                f.path == 'main.dart.00000000.wasm' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );
      } finally {
        await host.stop();
      }
    });

    test('stateful flag-toggle deploy simulation catches missing bootloaders and stale precache_manifest.json', () async {
      final Directory hashedDir = Directory(p.join(tempDir.path, 'hashed'))
        ..createSync(recursive: true);
      _populateSyntheticDeploy(hashedDir, includeWasm: true);

      final Directory plainDir = Directory(p.join(tempDir.path, 'plain'))
        ..createSync(recursive: true);
      void writePlain(String rel, String content) {
        final File f = File(p.join(plainDir.path, rel));
        f.parent.createSync(recursive: true);
        f.writeAsStringSync(content);
      }

      writePlain(
        'index.html',
        '<!DOCTYPE html><html><body>Plain</body></html>',
      );
      writePlain('flutter_bootstrap.js', '''
_flutter.buildConfig = {
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    },
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.js"
    }
  ]
};
''');
      writePlain('main.dart.wasm', '\x00asm\x01\x00\x00\x00${'w' * 2048}');
      writePlain(
        'main.dart.mjs',
        'export const instantiate = () => {}; // ${'m' * 2048}',
      );
      writePlain('main.dart.js', 'console.log("plain"); // ${'j' * 2048}');
      writePlain('assets/AssetManifest.bin.json', '{"assets":[]}');

      final Directory brokenPlainDir = Directory(
        p.join(tempDir.path, 'broken_plain'),
      )..createSync(recursive: true);
      File(p.join(plainDir.path, 'main.dart.js'))
          .copySync(p.join(brokenPlainDir.path, 'main.dart.js'));

      final HostingServer host = HostingServer(
        policy: HeaderPolicy.firebaseRules,
      );
      await host.start();
      try {
        // 1. Broken plain deploy missing index.html & flutter_bootstrap.js -> F-01 & F-02 fail
        await host.deployAtomic(brokenPlainDir);
        final CheckReport brokenReport = await UrlChecker(
          host.baseUri.toString(),
          requireWasm: false,
        ).analyze();
        expect(brokenReport.hasFailures, isTrue);
        expect(
          brokenReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.indexCacheHeader &&
                f.severity == Severity.fail,
          ),
          isTrue,
        );
        expect(
          brokenReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.bootstrapCacheHeader &&
                f.severity == Severity.fail,
          ),
          isTrue,
        );

        // 2. Overlay plain deploy over hashed deploy leaving stale precache_manifest.json -> F-08 fail
        await host.deployAtomic(hashedDir);
        await host.deployOverlay(plainDir);
        final CheckReport staleManifestReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(staleManifestReport.hasFailures, isTrue);
        expect(
          staleManifestReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.precacheManifestIntegrity &&
                f.severity == Severity.fail &&
                f.message.contains('unhashed deployment'),
          ),
          isTrue,
        );

        // 3. Clean atomic plain deploy -> 0 errors, 0 warnings
        await host.deployAtomic(plainDir);
        final CheckReport cleanPlainReport = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(cleanPlainReport.hasFailures, isFalse);
        expect(cleanPlainReport.hasWarnings, isFalse);
      } finally {
        await host.stop();
      }
    });

    test('allScenarios registers unique scenario IDs including S16 ContentHashFlagToggleScenario', () {
      final List<Scenario> scenarios = allScenarios();
      final Set<String> ids = <String>{};
      for (final Scenario s in scenarios) {
        expect(s.id, isNotEmpty);
        expect(s.title, isNotEmpty);
        expect(s.description, isNotEmpty);
        expect(ids.add(s.id), isTrue, reason: 'Duplicate scenario id ${s.id}');
      }
      expect(
        scenarios.whereType<ContentHashFlagToggleScenario>(),
        hasLength(1),
      );
      for (final String deferredId in const <String>[
        'S11.layout',
        'S11.js',
        'S11.wasm',
        'S11.baseHref',
        'S11.staticAssets',
        'S11.overlay',
        'S11.atomicSpa',
        'S11.incremental',
      ]) {
        expect(ids, contains(deferredId));
      }
    });

    test('Design B (flutter_build/<hash>/) deferred deploy validates across all HeaderPolicy variants', () async {
      final Directory designBDir = Directory(p.join(tempDir.path, 'design_b'))
        ..createSync(recursive: true);
      void writeFile(String rel, String content) {
        final File f = File(p.join(designBDir.path, rel));
        f.parent.createSync(recursive: true);
        f.writeAsStringSync(content);
      }

      writeFile(
        'index.html',
        '<!DOCTYPE html><html><body>Design B</body></html>',
      );
      writeFile('flutter_bootstrap.js', '''
_flutter.buildConfig = {
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "flutter_build/aaaa1111/main.dart.wasm",
      "jsSupportRuntimePath": "flutter_build/aaaa1111/main.dart.mjs"
    },
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "flutter_build/bbbb2222/main.dart.js"
    }
  ],
  "assetManifest": "AssetManifest.bin.10579154.json",
  "fontManifest": "FontManifest.e5f60718.json"
};
''');
      writeFile(
        'flutter_build/aaaa1111/main.dart.wasm',
        '\x00asm\x01\x00\x00\x00${'w' * 2048}',
      );
      writeFile(
        'flutter_build/aaaa1111/main.dart_module1.wasm',
        '\x00asm\x01\x00\x00\x00${'d' * 2048}',
      );
      writeFile(
        'flutter_build/aaaa1111/main.dart.mjs',
        'export const instantiate = () => {}; // ${'m' * 2048}',
      );
      writeFile(
        'flutter_build/bbbb2222/main.dart.js',
        'console.log("v1"); // ${'j' * 2048}',
      );
      writeFile(
        'flutter_build/bbbb2222/main.dart.js_1.part.js',
        'console.log("part1"); // ${'p' * 2048}',
      );
      writeFile('assets/AssetManifest.bin.10579154.json', '{"assets":[]}');
      writeFile('assets/FontManifest.e5f60718.json', '[]');
      writeFile('precache_manifest.json', '''
{
  "version": 1,
  "entries": [
    {"url": "assets/AssetManifest.bin.10579154.json", "hash": "10579154", "size": 13, "urlHashed": true},
    {"url": "assets/FontManifest.e5f60718.json", "hash": "e5f60718", "size": 2, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart.wasm", "hash": "5f77f974", "size": 2056, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart_module1.wasm", "hash": "66778899", "size": 2056, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart.mjs", "hash": "db41cfdb", "size": 2085, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js", "hash": "785ea741", "size": 2069, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js_1.part.js", "hash": "99aabbcc", "size": 2072, "urlHashed": true}
  ]
}
''');

      final HostingServer host = HostingServer(
        policy: HeaderPolicy.firebaseRules,
        spaRewrite: true,
      );
      await host.start();
      try {
        await host.deployAtomic(designBDir);

        final CheckReport passReport = await UrlChecker(host.baseUri.toString())
            .analyze();
        expect(
          passReport.hasErrors,
          isFalse,
          reason: passReport.findings.map((f) => f.toString()).join('\n'),
        );
        expect(
          passReport.hasWarnings,
          isFalse,
          reason: passReport.findings.map((f) => f.toString()).join('\n'),
        );
        expect(
          passReport.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.spaRewritePoisoning &&
                f.path == 'flutter_build/00000000/main.dart.wasm' &&
                f.severity == Severity.ok,
          ),
          isTrue,
        );

        host.policy = HeaderPolicy.spaFallbackTrap;
        final CheckReport spaFail = await UrlChecker(host.baseUri.toString())
            .analyze();
        expect(
          spaFail.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.spaRewritePoisoning &&
                f.path == 'flutter_build/00000000/main.dart.wasm' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );

        host.policy = HeaderPolicy.immutable404Trap;
        final CheckReport negCacheFail = await UrlChecker(
          host.baseUri.toString(),
        ).analyze();
        expect(
          negCacheFail.findings.any(
            (CheckFinding f) =>
                f.ruleId == FindingId.negativeCache404 &&
                f.path == 'flutter_build/00000000/main.dart.wasm' &&
                f.severity == Severity.error,
          ),
          isTrue,
        );
      } finally {
        await host.stop();
      }
    });
  });
}
