import 'dart:io';

import 'package:content_hash_check/content_hash_check.dart';
import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;
import 'package:test/test.dart';

void _populateSyntheticWasmDeploy(Directory dir) {
  void writeFile(String rel, String content) {
    final File f = File(p.join(dir.path, rel));
    f.parent.createSync(recursive: true);
    f.writeAsStringSync(content);
  }

  writeFile('index.html', '<!DOCTYPE html><html><body>App v1</body></html>');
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
  writeFile('main.dart.5f77f974.wasm', '\x00asm\x01\x00\x00\x00${'w' * 2048}');
  writeFile(
    'main.dart.db41cfdb.mjs',
    'export const instantiate = () => {}; // ${'m' * 2048}',
  );
  writeFile('main.dart.785ea741.js', 'console.log("v1"); // ${'j' * 2048}');
  writeFile('assets/AssetManifest.bin.10579154.json', '{"assets":[]}');
  writeFile('assets/AssetManifest.bin.json', '{"assets":[]}');
  writeFile('assets/FontManifest.e5f60718.json', '[]');
  writeFile('assets/assets/sub%20dir/space%20image.342887cc.png', 'spaced-png');
}

void main() {
  group(
    'E-01 & E-02: Real Firebase Emulator (superstatic) Backend + UrlChecker',
    () {
      late Directory tempDir;

      setUp(() {
        tempDir = Directory.systemTemp.createTempSync(
          'firebase_emulator_test_',
        );
      });

      tearDown(() {
        if (tempDir.existsSync()) {
          tempDir.deleteSync(recursive: true);
        }
      });

      test('proxies requests through real firebase emulators:start --only hosting and passes UrlChecker', () async {
        final Directory buildDir = Directory(p.join(tempDir.path, 'build'))
          ..createSync(recursive: true);
        _populateSyntheticWasmDeploy(buildDir);

        final HostingServer host = HostingServer(
          policy: HeaderPolicy.firebaseRules,
          useFirebaseEmulator: true,
        );
        await host.start();
        try {
          await host.deployAtomic(buildDir);

          // Verify raw superstatic headers pass through HostingServer unchanged
          final http.Response indexResp = await http.get(
            host.baseUri.resolve('index.html'),
          );
          expect(indexResp.statusCode, 200);
          expect(
            indexResp.headers['cache-control'],
            'max-age=0, must-revalidate',
          );
          expect(indexResp.headers['etag'], isNotNull);
          expect(indexResp.headers['etag']!.startsWith('"'), isFalse);

          final http.Response missingWasmResp = await http.get(
            host.baseUri.resolve('main.dart.00000000.wasm'),
          );
          expect(missingWasmResp.statusCode, 404);
          expect(
            missingWasmResp.headers['content-security-policy'],
            contains("default-src 'none'"),
          );

          final CheckReport report = await UrlChecker(
            host.baseUri.toString(),
            requireWasm: true,
          ).analyze();

          expect(
            report.hasErrors,
            isFalse,
            reason: report.findings.map((f) => f.toString()).join('\n'),
          );
          expect(
            report.hasWarnings,
            isFalse,
            reason: report.findings.map((f) => f.toString()).join('\n'),
          );

          for (final FindingId ruleId in <FindingId>[
            FindingId.wasmBuildTarget,
            FindingId.wasmMimeType,
            FindingId.javascriptMimeType,
            FindingId.hashedAssetCacheHeader,
            FindingId.spaRewritePoisoning,
            FindingId.negativeCache404,
            FindingId.payloadCompression,
          ]) {
            expect(
              report.findings.any(
                (CheckFinding f) =>
                    f.ruleId == ruleId && f.severity == Severity.ok,
              ),
              isTrue,
              reason:
                  'Expected ${ruleId.code} to be Severity.ok against '
                  'superstatic',
            );
          }
        } finally {
          await host.stop();
        }
      });

      test(
        'supports non-root basePath (/app/) with real firebase emulator',
        () async {
          final Directory buildDir = Directory(p.join(tempDir.path, 'build'))
            ..createSync(recursive: true);
          _populateSyntheticWasmDeploy(buildDir);

          final HostingServer host = HostingServer(
            policy: HeaderPolicy.firebaseRules,
            basePath: '/app/',
            useFirebaseEmulator: true,
          );
          await host.start();
          try {
            await host.deployAtomic(buildDir);
            final http.Response spacedResp = await http.get(
              host.baseUri.resolve(
                'assets/assets/sub%2520dir/space%2520image.342887cc.png',
              ),
            );
            expect(spacedResp.statusCode, 200);
            expect(spacedResp.body, 'spaced-png');
            final CheckReport report = await UrlChecker(
              host.baseUri.toString(),
              requireWasm: true,
            ).analyze();
            expect(report.hasErrors, isFalse);
            expect(report.hasWarnings, isFalse);
          } finally {
            await host.stop();
          }
        },
      );

      test('serves Design B flutter_build/** immutable and excludes it from SPA rewrites on real firebase emulator', () async {
        final Directory buildDir = Directory(
          p.join(tempDir.path, 'design_b_build'),
        )..createSync(recursive: true);
        void writeFile(String rel, String content) {
          final File f = File(p.join(buildDir.path, rel));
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

        final HostingServer host = HostingServer(
          policy: HeaderPolicy.firebaseRules,
          spaRewrite: true,
          useFirebaseEmulator: true,
        );
        await host.start();
        try {
          await host.deployAtomic(buildDir);

          final http.Response deferredWasm = await http.get(
            host.baseUri.resolve(
              'flutter_build/aaaa1111/main.dart_module1.wasm',
            ),
          );
          expect(deferredWasm.statusCode, 200);
          expect(
            deferredWasm.headers['cache-control'],
            'public, max-age=31536000, immutable',
          );

          final http.Response missingBuildWasm = await http.get(
            host.baseUri.resolve('flutter_build/00000000/main.dart.wasm'),
          );
          expect(missingBuildWasm.statusCode, 404);

          final http.Response clientRoute = await http.get(
            host.baseUri.resolve('app/settings'),
          );
          expect(clientRoute.statusCode, 200);
          expect(clientRoute.headers['content-type'], contains('text/html'));

          final CheckReport report = await UrlChecker(
            host.baseUri.toString(),
            requireWasm: true,
          ).analyze();
          expect(
            report.hasErrors,
            isFalse,
            reason: report.findings.map((f) => f.toString()).join('\n'),
          );
          expect(
            report.hasWarnings,
            isFalse,
            reason: report.findings.map((f) => f.toString()).join('\n'),
          );
        } finally {
          await host.stop();
        }
      });
    },
  );
}
