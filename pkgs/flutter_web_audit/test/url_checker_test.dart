import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'src/finding_matchers.dart';

void main() {
  _registerW01Tests();
  _registerW02Tests();
  _registerE02Tests();
  _registerF08Tests();
  _registerDesignBTests();
  _registerMissingBootloaderTests();
  _registerCustomDirectLoaderTests();
}

void _registerW01Tests() {
  group('W-01: First-Class WebAssembly (dart2wasm) Target Detection', () {
    test(
      'emits W-01 Severity.warn when flutter_bootstrap.js only has mainJsPath '
      'and requireWasm is true',
      () async {
        final report = await UrlChecker(
          'https://example.com',
          client: _buildBootstrapClient(
            bootstrapBody:
                '_flutter.buildConfig = {"builds": [ '
                '{"compileTarget": "dart2js", '
                '"mainJsPath": "main.dart.785ea741.js"}]};',
          ),
          minCompressionBytes: 100000,
        ).analyze();

        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .wasmBuildTarget,
              severity: .warn,
              message: contains('flutter build web --wasm --web-content-hash'),
            ),
          ),
        );
      },
    );

    test('emits W-01 Severity.ok when flutter_bootstrap.js only has mainJsPath '
        'and requireWasm is false', () async {
      final report = await UrlChecker(
        'https://example.com',
        client: _buildBootstrapClient(
          bootstrapBody:
              '_flutter.buildConfig = {"builds": [ '
              '{"compileTarget": "dart2js", '
              '"mainJsPath": "main.dart.785ea741.js"}]};',
        ),
        requireWasm: false,
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasWarnings, isFalse);
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .wasmBuildTarget,
            severity: .ok,
            message: contains('--no-wasm'),
          ),
        ),
      );
    });

    test('emits W-01 Severity.ok and validates .wasm (F-03, M-01) and .mjs '
        '(F-03, M-02) when mainWasmPath is present', () async {
      final report = await UrlChecker(
        'https://example.com',
        client: _buildBootstrapClient(
          bootstrapBody:
              '_flutter.buildConfig = {"builds": [ '
              '{"compileTarget": "dart2wasm", '
              '"mainWasmPath": "main.dart.5f77f974.wasm", '
              '"jsSupportRuntimePath": "main.dart.db41cfdb.mjs"}, '
              '{"compileTarget": "dart2js", '
              '"mainJsPath": "main.dart.785ea741.js"}], '
              '"assetManifest": "AssetManifest.bin.10579154.json", '
              '"fontManifest": "FontManifest.e5f60718.json"};',
        ),
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasErrors, isFalse);
      expect(report.hasWarnings, isFalse);
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .wasmBuildTarget,
            severity: .ok,
            message: contains('main.dart.5f77f974.wasm'),
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .wasmMimeType,
            path: 'main.dart.5f77f974.wasm',
            severity: .ok,
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .javascriptMimeType,
            path: 'main.dart.db41cfdb.mjs',
            severity: .ok,
          ),
        ),
      );
    });

    test('emits W-01 Severity.warn when mainWasmPath is empty/whitespace or '
        'dart2wasm is only in JS comments', () async {
      final emptyPathReport = await UrlChecker(
        'https://example.com',
        client: _buildBootstrapClient(
          bootstrapBody:
              '_flutter.buildConfig = {"builds": [ '
              '{"compileTarget": "dart2wasm", "mainWasmPath": "   "}, '
              '{"compileTarget": "dart2js", '
              '"mainJsPath": "main.dart.785ea741.js"}]};',
        ),
        minCompressionBytes: 100000,
      ).analyze();

      expect(
        emptyPathReport.findings,
        contains(isCheckFinding(ruleId: .wasmBuildTarget, severity: .warn)),
      );

      final commentedWasmReport = await UrlChecker(
        'https://example.com',
        client: _buildBootstrapClient(
          bootstrapBody:
              '// {"compileTarget": "dart2wasm", '
              '"mainWasmPath": "main.dart.5f77f974.wasm"}\n'
              '_flutter.buildConfig = {"builds": [ '
              '{"compileTarget": "dart2js", '
              '"mainJsPath": "main.dart.785ea741.js"}]};',
        ),
        minCompressionBytes: 100000,
      ).analyze();

      expect(
        commentedWasmReport.findings,
        contains(isCheckFinding(ruleId: .wasmBuildTarget, severity: .warn)),
      );
    });
  });
}

void _registerW02Tests() {
  group(
    'W-02: Synthetic Missing .wasm SPA Fallback & 404 Negative-Cache Probe',
    () {
      test(
        'fails with F-05 Severity.error when /main.dart.00000000.wasm returns '
        '200 text/html even if .js returns 404',
        () async {
          final report = await UrlChecker(
            'https://example.com',
            client: _buildWasmProbeClient(
              wasmStatus: 200,
              wasmContentType: 'text/html; charset=utf-8',
              wasmCacheControl: 'public, max-age=31536000, immutable',
              wasmBody: '<!DOCTYPE html><html></html>',
            ),
            minCompressionBytes: 100000,
          ).analyze();

          expect(
            report.findings,
            contains(
              isCheckFinding(
                ruleId: .spaRewritePoisoning,
                path: 'main.dart.00000000.wasm',
                severity: .error,
                message: allOf(
                  contains('0x3c21444f'),
                  contains('WebAssembly.compileStreaming'),
                ),
              ),
            ),
          );
        },
      );

      test(
        'fails with F-06 Severity.error when /main.dart.00000000.wasm returns '
        '404 with immutable',
        () async {
          final report = await UrlChecker(
            'https://example.com',
            client: _buildWasmProbeClient(
              wasmStatus: 404,
              wasmContentType: 'text/plain',
              wasmCacheControl: 'public, max-age=31536000, immutable',
            ),
            minCompressionBytes: 100000,
          ).analyze();

          expect(
            report.findings,
            contains(
              isCheckFinding(
                ruleId: .negativeCache404,
                path: 'main.dart.00000000.wasm',
                severity: .error,
              ),
            ),
          );
        },
      );

      test('emits F-05 Severity.ok when /main.dart.00000000.wasm returns 404 '
          'with no-store', () async {
        final report = await UrlChecker(
          'https://example.com',
          client: _buildWasmProbeClient(
            wasmStatus: 404,
            wasmContentType: 'text/plain',
            wasmCacheControl: 'no-store',
          ),
          minCompressionBytes: 100000,
        ).analyze();

        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .spaRewritePoisoning,
              path: 'main.dart.00000000.wasm',
              severity: .ok,
            ),
          ),
        );
      });
    },
  );
}

void _registerE02Tests() {
  group('E-02: Local Firebase superstatic emulator recognition', () {
    test(
      'recognizes superstatic on 127.0.0.1/localhost/[::1] for F-06 and C-01',
      () async {
        for (final url in <String>[
          'http://127.0.0.1:5000',
          'http://localhost:5000',
          'http://[::1]:5000',
        ]) {
          final report = await UrlChecker(
            url,
            client: _buildSuperstaticClient(),
          ).analyze();

          expect(report.hasErrors, isFalse, reason: 'Failed on $url');
          expect(report.hasWarnings, isFalse, reason: 'Warned on $url');
          expect(
            report.findings,
            contains(
              isCheckFinding(
                ruleId: .negativeCache404,
                severity: .ok,
                message: contains('superstatic'),
              ),
            ),
          );
          expect(
            report.findings,
            contains(
              isCheckFinding(
                ruleId: .payloadCompression,
                severity: .ok,
                message: contains('superstatic'),
              ),
            ),
          );
        }
      },
    );

    test(
      'still flags F-06 fail and C-01 warn on non-localhost domain',
      () async {
        final report = await UrlChecker(
          'https://example.web.app',
          client: _buildSuperstaticClient(),
        ).analyze();

        expect(report.hasErrors, isTrue);
        expect(report.hasWarnings, isTrue);
        expect(
          report.findings,
          contains(isCheckFinding(ruleId: .negativeCache404, severity: .error)),
        );
        expect(
          report.findings,
          contains(
            isCheckFinding(ruleId: .payloadCompression, severity: .warn),
          ),
        );
      },
    );
  });
}

void _registerF08Tests() {
  group('F-07 & F-08: precache_manifest.json validation', () {
    test('passes F-07 and F-08 when precache_manifest.json revalidates and all '
        'hashed entries match', () async {
      const validManifest = '''
{
  "version": 1,
  "entries": [
    {"url": "index.html", "hash": "11111111", "size": 13, "urlHashed": false},
    {"url": "flutter_bootstrap.js", "hash": "22222222", "size": 100, "urlHashed": false},
    {"url": "main.dart.5f77f974.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "main.dart.db41cfdb.mjs", "hash": "db41cfdb", "size": 36, "urlHashed": true},
    {"url": "main.dart.785ea741.js", "hash": "785ea741", "size": 19, "urlHashed": true},
    {"url": "assets/images/logo.342887cc.png", "hash": "342887cc", "size": 42, "urlHashed": true}
  ]
}
''';
      final report = await UrlChecker(
        'https://example.com',
        client: _buildPrecacheManifestClient(manifestBody: validManifest),
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasErrors, isFalse);
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .mutableAssetCacheHeader,
            path: 'precache_manifest.json',
            severity: .ok,
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .ok,
          ),
        ),
      );
    });

    test('fails F-08 when --source-maps mutates JS after hashing '
        '(urlHashed: false on hashed filename)', () async {
      const brokenSourceMapManifest = '''
{
  "version": 1,
  "entries": [
    {"url": "main.dart.5f77f974.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "main.dart.db41cfdb.mjs", "hash": "b8c4bc7f", "size": 36, "urlHashed": false},
    {"url": "main.dart.785ea741.js", "hash": "fca793b5", "size": 19, "urlHashed": false},
    {"url": "assets/images/logo.342887cc.png/", "hash": "00000000", "size": 42, "urlHashed": false}
  ]
}
''';
      final report = await UrlChecker(
        'https://example.com',
        client: _buildPrecacheManifestClient(
          manifestBody: brokenSourceMapManifest,
        ),
        minCompressionBytes: 100000,
      ).analyze();

      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .fail,
            message: allOf(
              contains('main.dart.785ea741.js'),
              contains('main.dart.db41cfdb.mjs'),
              contains('assets/images/logo.342887cc.png/'),
            ),
          ),
        ),
      );
    });

    test(
      'fails F-07 when precache_manifest.json is cached with max-age > 0 and '
      'F-08 when .map is included or entrypoint is missing',
      () async {
        const badManifest = '''
{
  "version": 1,
  "entries": [
    {"url": "main.dart.5f77f974.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "main.dart.785ea741.js.map", "hash": "785ea741", "size": 10, "urlHashed": true}
  ]
}
''';
        final report = await UrlChecker(
          'https://example.com',
          client: _buildPrecacheManifestClient(
            manifestBody: badManifest,
            manifestCacheControl: 'public, max-age=3600',
          ),
          minCompressionBytes: 100000,
        ).analyze();

        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .mutableAssetCacheHeader,
              path: 'precache_manifest.json',
              severity: .fail,
            ),
          ),
        );
        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .precacheManifestIntegrity,
              path: 'precache_manifest.json',
              severity: .fail,
              message: allOf(
                contains('main.dart.785ea741.js.map'),
                contains('main.dart.db41cfdb.mjs missing'),
              ),
            ),
          ),
        );
      },
    );

    test('fails F-08 when stale precache_manifest.json lingers on an unhashed '
        'deployment', () async {
      final unhashedWithStaleManifest = MockClient((
        http.Request request,
      ) async {
        final path = request.url.path;
        if (path == '/index.html' || path == '/') {
          return http.Response(
            '<html></html>',
            request.headers['if-none-match'] == '"v2"' ? 304 : 200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'etag': '"v2"',
            },
          );
        }
        if (path == '/flutter_bootstrap.js') {
          return http.Response(
            '_flutter.buildConfig = {"builds": [ '
            '{"compileTarget": "dart2js", "mainJsPath": "main.dart.js"}]};',
            200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'content-type': 'text/javascript',
            },
          );
        }
        if (path == '/main.dart.js') {
          return http.Response(
            'console.log("unhashed");',
            200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'content-type': 'application/javascript',
            },
          );
        }
        if (path == '/precache_manifest.json') {
          return http.Response(
            '{"version":1,"entries":['
            '{"url":"main.dart.785ea741.js","hash":"785ea741",'
            '"size":19,"urlHashed":true}]}',
            200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'content-type': 'application/json',
            },
          );
        }
        return http.Response(
          'Not Found',
          404,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
          },
        );
      });

      final report = await UrlChecker(
        'https://example.com',
        client: unhashedWithStaleManifest,
        requireWasm: false,
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasFailures, isTrue);
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .fail,
            message: allOf(
              contains('unhashed deployment'),
              contains('main.dart.js missing'),
              contains('main.dart.785ea741.js'),
            ),
          ),
        ),
      );
    });

    test('fails F-08 when precache_manifest.json lists stale main.dart.* '
        'entrypoints not in flutter_bootstrap.js', () async {
      const manifestWithStaleEntrypoint = '''
{
  "version": 1,
  "entries": [
    {"url": "main.dart.5f77f974.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "main.dart.db41cfdb.mjs", "hash": "db41cfdb", "size": 36, "urlHashed": true},
    {"url": "main.dart.785ea741.js", "hash": "785ea741", "size": 19, "urlHashed": true},
    {"url": "main.dart.deadbeef.js", "hash": "deadbeef", "size": 19, "urlHashed": true}
  ]
}
''';
      final report = await UrlChecker(
        'https://example.com',
        client: _buildPrecacheManifestClient(
          manifestBody: manifestWithStaleEntrypoint,
        ),
        minCompressionBytes: 100000,
      ).analyze();

      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .fail,
            message: contains('main.dart.deadbeef.js (stale entrypoint'),
          ),
        ),
      );
    });
  });
}

void _registerMissingBootloaderTests() {
  group(
    'F-01 & F-02: Missing index.html and flutter_bootstrap.js deployments',
    () {
      test('fails F-01 and F-02 when both index.html (and /) and '
          'flutter_bootstrap.js return 404', () async {
        final missingBootloadersClient = MockClient(
          (http.Request request) async => http.Response(
            'Not Found',
            404,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
            },
          ),
        );

        final report = await UrlChecker(
          'https://example.com',
          client: missingBootloadersClient,
          minCompressionBytes: 100000,
        ).analyze();

        expect(report.hasFailures, isTrue);
        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .indexCacheHeader,
              path: '/',
              severity: .fail,
              message: contains('404'),
            ),
          ),
        );
        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .bootstrapCacheHeader,
              path: 'flutter_bootstrap.js',
              severity: .fail,
              message: contains('404'),
            ),
          ),
        );
        expect(
          report.findings,
          isNot(
            contains(
              isCheckFinding().having(
                (CheckFinding f) => f.ruleId,
                'ruleId',
                isIn(const <FindingId>{
                  .revalidationValidators,
                  .conditionalRevalidation304,
                  .wasmBuildTarget,
                }),
              ),
            ),
          ),
        );
      });

      test('falls back from 404 /index.html to 200 / while failing F-02 on 404 '
          'flutter_bootstrap.js', () async {
        final rootOnlyMissingBootstrapClient = MockClient((
          http.Request request,
        ) async {
          if (request.url.path == '/') {
            return http.Response(
              '<html></html>',
              request.headers['if-none-match'] == '"root-v1"' ? 304 : 200,
              headers: <String, String>{
                'cache-control': 'max-age=0, must-revalidate',
                'etag': '"root-v1"',
              },
            );
          }
          return http.Response(
            'Not Found',
            404,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
            },
          );
        });

        final report = await UrlChecker(
          'https://example.com',
          client: rootOnlyMissingBootstrapClient,
          minCompressionBytes: 100000,
        ).analyze();

        expect(report.hasFailures, isTrue);
        expect(
          report.findings,
          contains(
            isCheckFinding(ruleId: .indexCacheHeader, path: '/', severity: .ok),
          ),
        );
        expect(
          report.findings,
          contains(
            isCheckFinding(
              ruleId: .bootstrapCacheHeader,
              path: 'flutter_bootstrap.js',
              severity: .fail,
              message: contains('404'),
            ),
          ),
        );
      });
    },
  );
}

void _registerCustomDirectLoaderTests() {
  group('Custom direct *.dart.js loader without flutter_bootstrap.js', () {
    test('probes direct *.dart.js?v=... and AssetManifest without failing F-02 '
        'or following a stale flutter_bootstrap.js on disk', () async {
      final requestedUris = <Uri>[];
      final client = _buildDirectLoaderClient(
        indexHtml: '''
<!DOCTYPE html>
<html>
<head>
  <script>window.flutterConfiguration = { canvasKitBaseUrl: "/canvaskit/" };</script>
</head>
<body>
  <script defer src="main.foss.dart.js?v=5.14.1" type="application/javascript"></script>
</body>
</html>
''',
        jsPath: '/main.foss.dart.js',
        serveStaleBootstrap: true,
        requestedUris: requestedUris,
      );

      final report = await UrlChecker(
        'https://example.com',
        client: client,
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasFailures, isFalse);
      expect(report.artifacts?.bootstrapResponse, isNull);
      expect(
        requestedUris.map((Uri u) => u.path),
        isNot(contains('/flutter_bootstrap.js')),
      );
      expect(
        requestedUris.map((Uri u) => u.path),
        isNot(contains('/main.dart.js')),
      );
      expect(
        requestedUris,
        contains(
          isA<Uri>()
              .having((Uri u) => u.path, 'path', '/main.foss.dart.js')
              .having((Uri u) => u.query, 'query', 'v=5.14.1'),
        ),
      );
      expect(
        report.findings,
        isNot(contains(isCheckFinding(ruleId: .bootstrapCacheHeader))),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .wasmBuildTarget,
            severity: .warn,
            path: 'main.foss.dart.js?v=5.14.1',
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            severity: .ok,
            path: 'main.foss.dart.js?v=5.14.1',
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .javascriptMimeType,
            severity: .ok,
            path: 'main.foss.dart.js?v=5.14.1',
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .mutableAssetCacheHeader,
            severity: .ok,
            path: 'assets/AssetManifest.bin.json',
          ),
        ),
      );

      final noWasmReport = await UrlChecker(
        'https://example.com',
        client: client,
        requireWasm: false,
        minCompressionBytes: 100000,
      ).analyze();
      expect(noWasmReport.hasWarnings, isFalse);
      expect(
        noWasmReport.findings,
        contains(
          isCheckFinding(
            ruleId: .wasmBuildTarget,
            severity: .ok,
            path: 'main.foss.dart.js?v=5.14.1',
            message: allOf(contains('JS-only'), contains('--no-wasm')),
          ),
        ),
      );
    });

    test('never fetches cross-origin or protocol-relative *.dart.js and strips '
        'same-origin authority before hash classification', () async {
      final crossOriginUris = <Uri>[];
      final crossOriginClient = _buildDirectLoaderClient(
        indexHtml:
            '<!DOCTYPE html><html><body> '
            '<script src="//evil.com/main.dart.js?v=1"></script> '
            '<script src="//169.254.169.254/latest/meta-data/a.dart.js"></script> '
            '<script src="https://cdn.other.com/widget.dart.js"></script> '
            '</body></html>',
        jsPath: '/main.dart.js',
        serveStaleBootstrap: false,
        requestedUris: crossOriginUris,
      );
      await UrlChecker(
        'https://example.com',
        client: crossOriginClient,
        minCompressionBytes: 100000,
      ).analyze();
      expect(
        crossOriginUris.map((Uri u) => u.host),
        everyElement('example.com'),
      );

      const hexHostUrl =
          'https://app.20261205.example.com/main.foss.dart.js?v=5.14.1';
      final hexHostUris = <Uri>[];
      final hexHostClient = _buildDirectLoaderClient(
        indexHtml:
            '<!DOCTYPE html><html><body> '
            '<script src="$hexHostUrl"></script> '
            '</body></html>',
        jsPath: '/main.foss.dart.js',
        serveStaleBootstrap: false,
        requestedUris: hexHostUris,
      );
      final hexHostReport = await UrlChecker(
        'https://app.20261205.example.com/',
        client: hexHostClient,
        minCompressionBytes: 100000,
      ).analyze();
      expect(hexHostReport.hasFailures, isFalse);
      expect(hexHostReport.artifacts?.hasHashedAssets, isFalse);
      expect(
        hexHostReport.findings,
        contains(
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            severity: .ok,
            path: '/main.foss.dart.js?v=5.14.1',
          ),
        ),
      );
    });

    test('strips query strings for hash classification while preserving '
        'flutter_bootstrap.js flow when referenced', () async {
      final numericQueryClient = _buildDirectLoaderClient(
        indexHtml:
            '<!DOCTYPE html><html><body> '
            '<script src="main.foss.dart.js?v=1.20261205.0"></script> '
            '</body></html>',
        jsPath: '/main.foss.dart.js',
        serveStaleBootstrap: false,
      );
      final numericQueryReport = await UrlChecker(
        'https://example.com',
        client: numericQueryClient,
        minCompressionBytes: 100000,
      ).analyze();
      expect(numericQueryReport.artifacts?.hasHashedAssets, isFalse);

      final hashedClient = _buildDirectLoaderClient(
        indexHtml:
            '<!DOCTYPE html><html><body> '
            '<script src="main.foss.dart.a1b2c3d4.js?v=5.14.1"></script> '
            '</body></html>',
        jsPath: '/main.foss.dart.a1b2c3d4.js',
        jsCacheControl: 'public, max-age=31536000, immutable',
        serveStaleBootstrap: false,
      );
      final hashedReport = await UrlChecker(
        'https://example.com',
        client: hashedClient,
        minCompressionBytes: 100000,
      ).analyze();
      expect(hashedReport.artifacts?.hasHashedAssets, isTrue);
      expect(
        hashedReport.findings,
        contains(
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            severity: .ok,
            path: 'main.foss.dart.a1b2c3d4.js?v=5.14.1',
          ),
        ),
      );

      final bootstrapRequested = <Uri>[];
      final withBootstrapClient = _buildDirectLoaderClient(
        indexHtml:
            '<!DOCTYPE html><html><body> '
            '<script src="flutter_bootstrap.js" async></script> '
            '<script src="main.foss.dart.js?v=5.14.1"></script> '
            '</body></html>',
        jsPath: '/main.foss.dart.js',
        serveStaleBootstrap: true,
        requestedUris: bootstrapRequested,
      );
      final withBootstrapReport = await UrlChecker(
        'https://example.com',
        client: withBootstrapClient,
        minCompressionBytes: 100000,
      ).analyze();
      expect(
        bootstrapRequested.map((Uri u) => u.path),
        contains('/flutter_bootstrap.js'),
      );
      expect(
        withBootstrapReport.findings,
        contains(
          isCheckFinding(
            ruleId: .bootstrapCacheHeader,
            severity: .ok,
            path: 'flutter_bootstrap.js',
          ),
        ),
      );
    });
  });
}

http.Client _buildDirectLoaderClient({
  required String indexHtml,
  required String jsPath,
  required bool serveStaleBootstrap,
  String jsCacheControl = 'max-age=0, must-revalidate',
  List<Uri>? requestedUris,
}) => MockClient((http.Request request) async {
  requestedUris?.add(request.url);
  final path = request.url.path;
  if (path == '/index.html' || path == '/') {
    return http.Response(
      indexHtml,
      request.headers['if-none-match'] == '"v1"' ? 304 : 200,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'etag': '"v1"',
        'content-type': 'text/html; charset=utf-8',
      },
    );
  }
  if (serveStaleBootstrap && path == '/flutter_bootstrap.js') {
    return http.Response(
      '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2js", '
      '"mainJsPath":"main.dart.js"}]};',
      200,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'content-type': 'application/javascript',
      },
    );
  }
  if (path == jsPath) {
    return http.Response(
      'console.log("custom dart2js");',
      200,
      headers: <String, String>{
        'cache-control': jsCacheControl,
        'content-type': 'application/javascript',
      },
    );
  }
  if (path == '/assets/AssetManifest.bin.json') {
    return http.Response(
      '{}',
      200,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'content-type': 'application/json',
      },
    );
  }
  return http.Response(
    'Not Found',
    404,
    headers: <String, String>{'cache-control': 'max-age=0, must-revalidate'},
  );
});

http.Client _buildBootstrapClient({
  required String bootstrapBody,
  String wasmCacheControl = 'public, max-age=31536000, immutable',
  String wasmContentType = 'application/wasm',
  String mjsCacheControl = 'public, max-age=31536000, immutable',
  String mjsContentType = 'text/javascript',
}) => MockClient(
  (http.Request request) async => _handleBootstrapRequest(
    request,
    bootstrapBody: bootstrapBody,
    wasmCacheControl: wasmCacheControl,
    wasmContentType: wasmContentType,
    mjsCacheControl: mjsCacheControl,
    mjsContentType: mjsContentType,
  ),
);

http.Response _handleBootstrapRequest(
  http.Request request, {
  required String bootstrapBody,
  required String wasmCacheControl,
  required String wasmContentType,
  required String mjsCacheControl,
  required String mjsContentType,
}) {
  final path = request.url.path;
  if (path == '/index.html' || path == '/') {
    return http.Response(
      '<html></html>',
      request.headers['if-none-match'] == '"v1"' ? 304 : 200,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'etag': '"v1"',
      },
    );
  }
  if (path == '/flutter_bootstrap.js') {
    return http.Response(
      bootstrapBody,
      200,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'content-type': 'text/javascript',
      },
    );
  }
  if (path == '/main.dart.5f77f974.wasm') {
    return http.Response(
      '\x00asm\x01\x00\x00\x00',
      200,
      headers: <String, String>{
        'cache-control': wasmCacheControl,
        'content-type': wasmContentType,
      },
    );
  }
  if (path == '/main.dart.db41cfdb.mjs') {
    return http.Response(
      'export const instantiate = () => {};',
      200,
      headers: <String, String>{
        'cache-control': mjsCacheControl,
        'content-type': mjsContentType,
      },
    );
  }
  if (path == '/main.dart.785ea741.js') {
    return http.Response(
      'console.log("app");',
      200,
      headers: <String, String>{
        'cache-control': 'public, max-age=31536000, immutable',
        'content-type': 'application/javascript',
      },
    );
  }
  if (path == '/assets/AssetManifest.bin.10579154.json' ||
      path == '/assets/FontManifest.e5f60718.json') {
    return http.Response(
      '{}',
      200,
      headers: <String, String>{
        'cache-control': 'public, max-age=31536000, immutable',
        'content-type': 'application/json',
      },
    );
  }
  return http.Response(
    'Not Found',
    404,
    headers: <String, String>{'cache-control': 'max-age=0, must-revalidate'},
  );
}

http.Client _buildWasmProbeClient({
  required int wasmStatus,
  required String wasmContentType,
  required String wasmCacheControl,
  String wasmBody = 'Not Found',
}) => MockClient((http.Request request) async {
  if (request.url.path == '/main.dart.00000000.wasm') {
    return http.Response(
      wasmBody,
      wasmStatus,
      headers: <String, String>{
        'cache-control': wasmCacheControl,
        'content-type': wasmContentType,
      },
    );
  }
  return _handleBootstrapRequest(
    request,
    bootstrapBody:
        '_flutter.buildConfig = {"builds": [ '
        '{"compileTarget": "dart2wasm", '
        '"mainWasmPath": "main.dart.5f77f974.wasm", '
        '"jsSupportRuntimePath": "main.dart.db41cfdb.mjs"}, '
        '{"compileTarget": "dart2js", '
        '"mainJsPath": "main.dart.785ea741.js"}]};',
    wasmCacheControl: 'public, max-age=31536000, immutable',
    wasmContentType: 'application/wasm',
    mjsCacheControl: 'public, max-age=31536000, immutable',
    mjsContentType: 'text/javascript',
  );
});

MockClient _buildSuperstaticClient() => MockClient(_handleSuperstaticRequest);

Future<http.Response> _handleSuperstaticRequest(http.Request request) async {
  final path = request.url.path;
  if (path == '/index.html' || path == '/flutter_bootstrap.js') {
    final body = path == '/flutter_bootstrap.js'
        ? '_flutter.buildConfig = {"builds": [ '
              '{"compileTarget": "dart2wasm", '
              '"mainWasmPath": "main.dart.5f77f974.wasm", '
              '"jsSupportRuntimePath": "main.dart.db41cfdb.mjs"}]};'
        : '<html></html>';
    return http.Response(
      body,
      200,
      request: request,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'etag': '319936f5c0f8203a7759ef58ec667249',
        'content-type': path.endsWith('.js')
            ? 'application/javascript'
            : 'text/html; charset=utf-8',
      },
    );
  }
  if (path == '/main.dart.5f77f974.wasm' || path == '/main.dart.db41cfdb.mjs') {
    return http.Response(
      'x' * 2048,
      200,
      request: request,
      headers: <String, String>{
        'cache-control': 'public, max-age=31536000, immutable',
        'etag': '319936f5c0f8203a7759ef58ec667249',
        'content-type': path.endsWith('.wasm')
            ? 'application/wasm'
            : 'application/javascript',
      },
    );
  }
  if (path == '/assets/AssetManifest.bin.json') {
    return http.Response(
      '{}',
      200,
      request: request,
      headers: <String, String>{
        'cache-control': 'max-age=0, must-revalidate',
        'etag': '319936f5c0f8203a7759ef58ec667249',
        'content-type': 'application/json',
      },
    );
  }
  return http.Response(
    'Cannot GET $path',
    404,
    request: request,
    headers: <String, String>{
      'cache-control': 'public, max-age=31536000, immutable',
      'content-security-policy': "default-src 'none'",
      'content-type': 'text/html; charset=utf-8',
    },
  );
}

http.Client _buildPrecacheManifestClient({
  required String manifestBody,
  String manifestCacheControl = 'max-age=0, must-revalidate',
}) => MockClient((http.Request request) async {
  if (request.url.path == '/precache_manifest.json') {
    return http.Response(
      manifestBody,
      200,
      headers: <String, String>{
        'cache-control': manifestCacheControl,
        'content-type': 'application/json',
      },
    );
  }
  return _handleBootstrapRequest(
    request,
    bootstrapBody:
        '_flutter.buildConfig = {"builds": [ '
        '{"compileTarget": "dart2wasm", '
        '"mainWasmPath": "main.dart.5f77f974.wasm", '
        '"jsSupportRuntimePath": "main.dart.db41cfdb.mjs"}, '
        '{"compileTarget": "dart2js", '
        '"mainJsPath": "main.dart.785ea741.js"}]};',
    wasmCacheControl: 'public, max-age=31536000, immutable',
    wasmContentType: 'application/wasm',
    mjsCacheControl: 'public, max-age=31536000, immutable',
    mjsContentType: 'text/javascript',
  );
});

void _registerDesignBTests() {
  group('Design B: flutter_build/<hash>/ layout & deferred loading', () {
    const validDesignBManifest = '''
{
  "version": 1,
  "entries": [
    {"url": "index.html", "hash": "11111111", "size": 13, "urlHashed": false},
    {"url": "flutter_bootstrap.js", "hash": "22222222", "size": 100, "urlHashed": false},
    {"url": "flutter_build/aaaa1111/main.dart.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart_module1.wasm", "hash": "66778899", "size": 8, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart.mjs", "hash": "db41cfdb", "size": 36, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js", "hash": "785ea741", "size": 19, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js_1.part.js", "hash": "99aabbcc", "size": 19, "urlHashed": true},
    {"url": "assets/AssetManifest.bin.10579154.json", "hash": "10579154", "size": 2, "urlHashed": true},
    {"url": "assets/FontManifest.e5f60718.json", "hash": "e5f60718", "size": 2, "urlHashed": true}
  ]
}
''';

    http.Client buildDesignBClient({
      String flutterBuildCacheControl = 'public, max-age=31536000, immutable',
      String manifestBody = validDesignBManifest,
      bool spaFallbackOnFlutterBuildMissing = false,
    }) => MockClient((http.Request request) async {
      final path = request.url.path;
      if (path == '/index.html' || path == '/') {
        return http.Response(
          '<html></html>',
          request.headers['if-none-match'] == '"v1"' ? 304 : 200,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
            'etag': '"v1"',
            'content-type': 'text/html; charset=utf-8',
          },
        );
      }
      if (path == '/flutter_bootstrap.js') {
        return http.Response(
          '_flutter.buildConfig = {"builds": [ '
          '{"compileTarget": "dart2wasm", '
          '"mainWasmPath": "flutter_build/aaaa1111/main.dart.wasm", '
          '"jsSupportRuntimePath": "flutter_build/aaaa1111/main.dart.mjs"}, '
          '{"compileTarget": "dart2js", '
          '"mainJsPath": "flutter_build/bbbb2222/main.dart.js"}], '
          '"assetManifest": "AssetManifest.bin.10579154.json", '
          '"fontManifest": "FontManifest.e5f60718.json"};',
          200,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
            'content-type': 'text/javascript',
          },
        );
      }
      if (path == '/flutter_build/aaaa1111/main.dart.wasm') {
        return http.Response(
          'wasm',
          200,
          headers: <String, String>{
            'cache-control': flutterBuildCacheControl,
            'content-type': 'application/wasm',
          },
        );
      }
      if (path == '/flutter_build/aaaa1111/main.dart.mjs' ||
          path == '/flutter_build/bbbb2222/main.dart.js') {
        return http.Response(
          'console.log("ok");',
          200,
          headers: <String, String>{
            'cache-control': flutterBuildCacheControl,
            'content-type': 'text/javascript',
          },
        );
      }
      if (path == '/assets/AssetManifest.bin.10579154.json' ||
          path == '/assets/FontManifest.e5f60718.json') {
        return http.Response(
          '{}',
          200,
          headers: <String, String>{
            'cache-control': 'public, max-age=31536000, immutable',
            'content-type': 'application/json',
          },
        );
      }
      if (path == '/precache_manifest.json') {
        return http.Response(
          manifestBody,
          200,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
            'content-type': 'application/json',
          },
        );
      }
      if (spaFallbackOnFlutterBuildMissing &&
          path.startsWith('/flutter_build/00000000/')) {
        return http.Response(
          '<!DOCTYPE html><html></html>',
          200,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
            'content-type': 'text/html; charset=utf-8',
          },
        );
      }
      return http.Response(
        'Not Found',
        404,
        headers: <String, String>{
          'cache-control': 'max-age=0, must-revalidate',
        },
      );
    });

    test('passes W-01, F-03, F-05, F-06, F-08 cleanly on Design B layout with '
        'deferred chunks in precache_manifest.json', () async {
      final report = await UrlChecker(
        'https://example.com',
        client: buildDesignBClient(),
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.hasFailures, isFalse, reason: '${report.findings}');
      expect(report.hasWarnings, isFalse, reason: '${report.findings}');
      expect(report.artifacts?.hasHashedAssets, isTrue);
      expect(
        report.findings,
        containsAll(<Matcher>[
          isCheckFinding(
            ruleId: .wasmBuildTarget,
            severity: .ok,
            message: contains('flutter_build/aaaa1111/main.dart.wasm'),
          ),
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            path: 'flutter_build/aaaa1111/main.dart.wasm',
            severity: .ok,
          ),
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            path: 'flutter_build/bbbb2222/main.dart.js',
            severity: .ok,
          ),
          isCheckFinding(
            ruleId: .spaRewritePoisoning,
            path: 'flutter_build/00000000/main.dart.wasm',
            severity: .ok,
          ),
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .ok,
          ),
        ]),
      );
    });

    test(
      'fails F-03 when flutter_build/<hash>/ assets lack immutable caching '
      'and fails F-05 when SPA rewrite does not exclude flutter_build/**',
      () async {
        final report = await UrlChecker(
          'https://example.com',
          client: buildDesignBClient(
            flutterBuildCacheControl: 'max-age=3600',
            spaFallbackOnFlutterBuildMissing: true,
          ),
          minCompressionBytes: 100000,
        ).analyze();

        expect(report.hasFailures, isTrue);
        expect(
          report.findings,
          containsAll(<Matcher>[
            isCheckFinding(
              ruleId: .hashedAssetCacheHeader,
              path: 'flutter_build/aaaa1111/main.dart.wasm',
              severity: .fail,
            ),
            isCheckFinding(
              ruleId: .hashedAssetCacheHeader,
              path: 'flutter_build/bbbb2222/main.dart.js',
              severity: .fail,
            ),
            isCheckFinding(
              ruleId: .spaRewritePoisoning,
              path: 'flutter_build/00000000/main.dart.wasm',
              severity: .fail,
            ),
            isCheckFinding(
              ruleId: .spaRewritePoisoning,
              path: 'flutter_build/00000000/main.dart.js',
              severity: .fail,
            ),
          ]),
        );
      },
    );

    test('fails F-08 on Design B urlHashed:false, .map leak, or stale '
        'flutter_build/<old-hash>/ entries', () async {
      const brokenDesignBManifest = '''
{
  "version": 1,
  "entries": [
    {"url": "flutter_build/aaaa1111/main.dart.wasm", "hash": "5f77f974", "size": 8, "urlHashed": true},
    {"url": "flutter_build/aaaa1111/main.dart.mjs", "hash": "db41cfdb", "size": 36, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js", "hash": "785ea741", "size": 19, "urlHashed": true},
    {"url": "flutter_build/bbbb2222/main.dart.js_1.part.js", "hash": "99aabbcc", "size": 19, "urlHashed": false},
    {"url": "flutter_build/aaaa1111/main.dart.wasm.map", "hash": "deadbeef", "size": 19, "urlHashed": true},
    {"url": "flutter_build/deadbeef/main.dart_module1.wasm", "hash": "12345678", "size": 8, "urlHashed": true}
  ]
}
''';
      final report = await UrlChecker(
        'https://example.com',
        client: buildDesignBClient(manifestBody: brokenDesignBManifest),
        minCompressionBytes: 100000,
      ).analyze();

      expect(
        report.findings,
        contains(
          isCheckFinding(
            ruleId: .precacheManifestIntegrity,
            path: 'precache_manifest.json',
            severity: .fail,
            message: allOf(
              contains('flutter_build/bbbb2222/main.dart.js_1.part.js'),
              contains('flutter_build/aaaa1111/main.dart.wasm.map'),
              contains('flutter_build/deadbeef/main.dart_module1.wasm'),
            ),
          ),
        ),
      );
    });

    test('still flags unhashed root main.dart.js and non-hex flutter_build/ '
        'paths as unhashed', () async {
      final client = MockClient((http.Request request) async {
        final path = request.url.path;
        if (path == '/index.html' || path == '/') {
          return http.Response(
            '<html></html>',
            200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'etag': '"v1"',
            },
          );
        }
        if (path == '/flutter_bootstrap.js') {
          return http.Response(
            '_flutter.buildConfig = {"builds": [ '
            '{"compileTarget": "dart2wasm", '
            '"mainWasmPath": "flutter_build/not-hex!/main.dart.wasm", '
            '"jsSupportRuntimePath": "main.dart.mjs"}, '
            '{"compileTarget": "dart2js", "mainJsPath": "main.dart.js"}]};',
            200,
            headers: <String, String>{
              'cache-control': 'max-age=0, must-revalidate',
              'content-type': 'text/javascript',
            },
          );
        }
        if (path == '/flutter_build/not-hex!/main.dart.wasm' ||
            path == '/main.dart.mjs' ||
            path == '/main.dart.js') {
          return http.Response(
            'x',
            200,
            headers: <String, String>{
              'cache-control': 'public, max-age=31536000, immutable',
              'content-type': path.endsWith('.wasm')
                  ? 'application/wasm'
                  : 'text/javascript',
            },
          );
        }
        return http.Response(
          'Not Found',
          404,
          headers: <String, String>{
            'cache-control': 'max-age=0, must-revalidate',
          },
        );
      });

      final report = await UrlChecker(
        'https://example.com',
        client: client,
        minCompressionBytes: 100000,
      ).analyze();

      expect(report.artifacts?.hasHashedAssets, isFalse);
      expect(
        report.findings,
        containsAll(<Matcher>[
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            path: 'flutter_build/not-hex!/main.dart.wasm',
            severity: .fail,
            message: contains('Unhashed'),
          ),
          isCheckFinding(
            ruleId: .hashedAssetCacheHeader,
            path: 'main.dart.js',
            severity: .fail,
            message: contains('Unhashed'),
          ),
        ]),
      );
    });
  });
}
