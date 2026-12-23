@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';

import 'src/finding_matchers.dart';

void main() {
  group('StaticAuditor', () {
    late HttpServer server;

    tearDown(() async {
      await server.close(force: true);
    });

    test('blocks loopback by default (SSRF protection)', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response.write('<html></html>');
          await req.response.close();
        });

      final auditor = StaticAuditor();
      addTearDown(auditor.close);

      await expectLater(
        auditor.audit('http://127.0.0.1:${server.port}/'),
        throwsA(isA<SsrfBlockedException>()),
      );
    });

    test('audits clean hashed Wasm deployment with COOP/COEP, Brotli sizes, '
        'and compact JSON < 4 KB', () async {
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        sourceMappingUrl: 'main.dart.5f77f974.wasm.map',
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc1234567890",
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
  "fontManifest": "FontManifest.e5f60718.json",
  "wasmHashes": {"main.dart.5f77f974.wasm": "5f77f974", "main.dart_module1.wasm": "11223344"}
};
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: true,
        coopCoep: true,
        exposeSourceMap: false,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.optimal);
      expect(report.wrapperKind, 'standalone');
      expect(report.needsTier1WrapperResolution, isFalse);
      expect(report.headers.crossOriginIsolated, isTrue);
      expect(report.buildConfig?.engineRevision, 'abc1234567890');
      expect(report.buildConfig?.usesContentHash, isTrue);
      expect(report.buildConfig?.deferredWasmSplitDetected, isTrue);
      expect(report.wasmInspection?.valid, isTrue);
      expect(report.wasmInspection?.usesJsStringBuiltins, isTrue);
      expect(report.payloadSizes, isNotEmpty);
      expect(report.sourceMaps, hasLength(1));
      expect(report.sourceMaps.single.reachable, isFalse);
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .publicSourceMaps))),
      );

      final jsonText = ReportFormatter.formatJson(report);
      expect(utf8.encode(jsonText), hasLength(lessThan(4096)));
      final decoded = jsonDecode(jsonText) as Map<String, Object?>;
      expect(decoded, containsPair('needs_tier1_wrapper_resolution', isFalse));
      expect(decoded, containsPair('caching_posture', 'optimal'));

      final markdown = ReportFormatter.formatMarkdown(report);
      expect(markdown, contains('- **Caching Posture**: `optimal`'));
      expect(markdown, contains('## App-Actionable Wins'));
      expect(markdown, contains('## Platform Rough Edges'));
    });

    test('flags unstripped Custom(name), embedded base64 TTF, reachable '
        'source map, missing COOP/COEP, and heavy fonts', () async {
      final ttfBase64 = 'AAEAAA${'Ab+/' * 1022}==';
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: false,
        includeJsTagImport: true,
        nameSectionBytes: 512,
        sourceMappingUrl: 'main.dart.wasm.map',
        importedStrings: <String>[ttfBase64],
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "deadbeef",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    }
  ]
};
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: false,
        coopCoep: false,
        exposeSourceMap: true,
        fontCount: 8,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.findings,
        contains(isAuditFinding(id: .unhashedContent, severity: .info)),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .missingCoopCoep, severity: .warn)),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .unstrippedWasmNameSection,
            severity: .warn,
            owner: .app,
            impactBytes: greaterThan(0),
          ),
        ),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(id: .missingJsStringBuiltins, owner: .platform),
        ),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .wasmJsTagExceptions, owner: .platform)),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .embeddedWasmFonts, severity: .warn)),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .publicSourceMaps, severity: .warn)),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .heavyEagerFontManifest, severity: .warn)),
      );
      expect(report.fontAudit?.embeddedTtfCount, greaterThan(0));
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.optimizable);

      final strictAuditor = StaticAuditor(
        allowPrivateIps: true,
        strictContentHash: true,
      );
      addTearDown(strictAuditor.close);
      final strictReport = await strictAuditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(strictReport.cachingPosture, CachingPosture.broken);
      expect(
        strictReport.findings,
        contains(isAuditFinding(id: .unhashedContent, severity: .fail)),
      );
    });

    test('short-circuits non-standalone SPA/iframe wrapper without false '
        'F-02/F-05 failures', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response.headers.set('content-type', 'text/html; charset=utf-8');
          req.response.write(
            '<!DOCTYPE html><html><body> '
            '<iframe src="https://app.example/embed" inert></iframe> '
            '</body></html>',
          );
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.wrapperKind, 'iframe_embed');
      expect(report.needsTier1WrapperResolution, isTrue);
      expect(report.cachingPosture, isNull);
      expect(report.hasFailures, isFalse);
      expect(
        report.findings,
        contains(isAuditFinding(id: .wrapperIframeEmbed)),
      );
      expect(report.findings, contains(isAuditFinding(id: .wrapperNeedsTier1)));
      expect(
        report.findings,
        isNot(
          contains(
            isAuditFinding().having(
              (AuditFinding f) => f.id,
              'id',
              isIn(const <FindingId>{
                .bootstrapCacheHeader,
                .spaRewritePoisoning,
              }),
            ),
          ),
        ),
      );
    });

    test('audits custom-named direct JS loader without F-02 and ignores stale '
        'unused flutter_bootstrap.js on disk', () async {
      final requestedPaths = <String>[];
      final requestedQueries = <String, String>{};
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          final path = req.uri.path;
          requestedPaths.add(path);
          if (req.uri.query.isNotEmpty) {
            requestedQueries[path] = req.uri.query;
          }
          if (path == '/' || path == '/index.html') {
            if (req.headers.value('if-none-match') == '"inv-v1"') {
              req.response.statusCode = 304;
              await req.response.close();
              return;
            }
            req.response.headers
              ..set('content-type', 'text/html; charset=utf-8')
              ..set('cache-control', 'max-age=0, must-revalidate')
              ..set('etag', '"inv-v1"');
            req.response.write('''
<!DOCTYPE html>
<html lang="en">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script>
    window.flutterConfiguration = { canvasKitBaseUrl: "/canvaskit/" };
  </script>
</head>
<body>
  <script>
    navigator.serviceWorker.register('flutter_service_worker.js?v=5.14.1');
  </script>
  <script defer src="main.foss.dart.js?v=5.14.1" type="application/javascript"></script>
</body>
</html>
''');
          } else if (path == '/flutter_bootstrap.js') {
            req.response.headers
              ..set('content-type', 'application/javascript')
              ..set('cache-control', 'max-age=0, must-revalidate');
            req.response.write(
              '_flutter.buildConfig = {"builds":[{"compileTarget":"dart2js", '
              '"mainJsPath":"main.dart.js"}]};',
            );
          } else if (path == '/main.foss.dart.js') {
            _writeCompressed(
              req,
              utf8.encode('console.log("foss"); // ${'x' * 2048}'),
              'application/javascript',
              'max-age=0, must-revalidate',
            );
          } else if (path == '/assets/AssetManifest.bin.json') {
            req.response.headers
              ..set('content-type', 'application/json')
              ..set('cache-control', 'max-age=0, must-revalidate');
            req.response.write('{}');
          } else {
            req.response
              ..statusCode = 404
              ..headers.set('cache-control', 'no-cache');
          }
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.wrapperKind, 'standalone');
      expect(report.needsTier1WrapperResolution, isFalse);
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.optimizable);
      expect(report.buildConfig?.hasDart2Js, isTrue);
      expect(report.buildConfig?.hasDart2Wasm, isFalse);
      expect(report.buildConfig?.compileTargets, <String>['dart2js']);
      expect(report.buildConfig?.canvasKitBaseUrl, '/canvaskit/');
      expect(report.buildConfig?.usesGstaticCanvasKitCdn, isFalse);
      expect(requestedPaths, isNot(contains('/flutter_bootstrap.js')));
      expect(requestedPaths, isNot(contains('/main.dart.js')));
      expect(requestedQueries, containsPair('/main.foss.dart.js', 'v=5.14.1'));
      expect(
        report.payloadSizes,
        contains(
          isA<PayloadSizeEntry>()
              .having(
                (PayloadSizeEntry e) => e.path,
                'path',
                'main.foss.dart.js?v=5.14.1',
              )
              .having((PayloadSizeEntry e) => e.kind, 'kind', 'js')
              .having(
                (PayloadSizeEntry e) => e.decodedBytes,
                'decodedBytes',
                greaterThan(0),
              ),
        ),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .wasmBuildTarget, severity: .warn)),
      );
      expect(
        report.findings,
        isNot(
          contains(
            isAuditFinding().having(
              (AuditFinding f) => f.id,
              'id',
              isIn(const <FindingId>{
                .bootstrapCacheHeader,
                .wrapperNeedsTier1,
              }),
            ),
          ),
        ),
      );
    });

    test('fails with HTTP-01 and needsTier1WrapperResolution=false on 404 '
        'landing URL', () async {
      server = (await HttpServer.bind(InternetAddress.loopbackIPv4, 0))
        ..listen((HttpRequest req) async {
          req.response
            ..statusCode = 404
            ..headers.set('content-type', 'text/html; charset=utf-8')
            ..write('<html><body>Not Found</body></html>');
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit(
        'http://127.0.0.1:${server.port}/missing-page',
      );
      expect(report.hasFailures, isTrue);
      expect(report.needsTier1WrapperResolution, isFalse);
      expect(report.cachingPosture, isNull);
      expect(
        report.findings,
        contains(isAuditFinding(id: .landingHttpError, severity: .fail)),
      );
    });

    test('reconciles Brotli-only compression, emits HD-02 under COOP/COEP, '
        'reports true identity decoded_bytes on engine Wasm, and ignores HTML '
        'font fallbacks', () async {
      final rleTable = ('1eA63W95E95G92R95F95O95Rb25C63H95Tc25Ch63H92Sa' * 1773)
          .substring(0, 81551);
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        strippedModuleNameStub: true,
        importedStrings: <String>[rleTable],
      );
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "useLocalCanvasKit": true,
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.5f77f974.wasm",
      "jsSupportRuntimePath": "main.dart.db41cfdb.mjs"
    }
  ],
  "fontManifest": "FontManifest.e5f60718.json"
};
_flutter.loader.load({config: {forceSingleThreadedSkwasm: true}});
''';

      server = await _startFixtureServer(
        wasmBytes: wasmBytes,
        bootstrapJs: bootstrap,
        hashed: true,
        coopCoep: true,
        exposeSourceMap: false,
        brotliOnly: true,
        serveEngineRuntimes: true,
        htmlFallbackFonts: true,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .unstrippedWasmNameSection))),
      );
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .embeddedWasmBase64Blobs))),
      );
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .payloadCompression))),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .skwasmForcedSingleThreaded)),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .uncompressedSelfHostedEngine)),
      );

      final skwasmEntry = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/skwasm.wasm',
      );
      expect(skwasmEntry.decodedBytes, 4096);
      expect(skwasmEntry.brotliWireBytes, 1024);

      final canvaskitEntry = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/canvaskit.wasm',
      );
      expect(canvaskitEntry.decodedBytes, 8192);
      expect(canvaskitEntry.brotliWireBytes, isNull);
      expect(report.fontAudit?.probedFontCount, 0);
      expect(report.fontAudit?.totalWireBytes, 0);
      expect(report.fontAudit?.totalBrotliBytes, 0);
    });

    test('handles gzip-only GitHub Pages host cleanly without SZ-02 or WI-08 '
        'false positives', () async {
      final base36Table = List<String>.generate(
        5000,
        (int i) => '${i.toRadixString(36)},',
      ).join();
      final rleTable = '1eA63W95E95G92R95F95O95Rb25C63H95Tc' * 600;
      final wasmBytes = _buildSyntheticWasm(
        includeJsStringImport: true,
        includeJsTagImport: true,
        sourceMappingUrl: 'main.dart.wasm.map',
        importedStrings: <String>[base36Table, rleTable],
      );
      const bootstrap = '''
//# sourceMappingURL=flutter.js.map
_flutter.buildConfig = {
  "engineRevision": "rev123",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    }
  ]
};
''';

      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      final fontRaw = List<int>.filled(8192, 0x46);
      final fontGzip = gzip.encode(fontRaw);
      final skwasmRaw = List<int>.filled(4096, 0x57);
      final skwasmGzip = gzip.encode(skwasmRaw);

      server.listen(
        (HttpRequest req) => _handleGitHubPagesGzipRequest(
          req,
          bootstrap: bootstrap,
          wasmBytes: wasmBytes,
          fontRaw: fontRaw,
          skwasmRaw: skwasmRaw,
          skwasmGzip: skwasmGzip,
        ),
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.headers.detectedPlatform, HostPlatform.githubPages.name);
      expect(report.hasFailures, isFalse);
      expect(report.cachingPosture, CachingPosture.suboptimal);

      final byId = <FindingId, List<AuditFinding>>{};
      for (final f in report.findings) {
        byId.putIfAbsent(f.id, () => <AuditFinding>[]).add(f);
      }
      expect(byId, isNot(contains(FindingId.uncompressedSelfHostedEngine)));
      expect(
        byId,
        containsPair(FindingId.unusedLocalCanvasKit, <Matcher>[
          isAuditFinding(
            owner: .app,
            impactBytes: isNull,
            remediation: contains('Brotli'),
          ),
        ]),
      );
      expect(byId, isNot(contains(FindingId.largeAppWasmStrings)));
      expect(
        byId,
        containsPair(FindingId.engineWasmUnicodeTables, <Matcher>[
          isAuditFinding(owner: .platform),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.hostLockedCacheControl, <Matcher>[
          isAuditFinding(owner: .platform, severity: .warn),
        ]),
      );
      expect(byId, isNot(contains(FindingId.indexCacheHeader)));
      expect(byId, isNot(contains(FindingId.bootstrapCacheHeader)));
      expect(byId, isNot(contains(FindingId.hashedAssetCacheHeader)));
      expect(byId, isNot(contains(FindingId.mutableAssetCacheHeader)));
      expect(
        byId,
        containsPair(FindingId.missingCoopCoep, <Matcher>[
          isAuditFinding(owner: .platform),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.missingHtmlLang, <Matcher>[
          isAuditFinding(owner: .app),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.viewportZoomRestriction, <Matcher>[
          isAuditFinding(owner: .app),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.missingGstaticPreconnect, <Matcher>[
          isAuditFinding(owner: .app),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.defaultTemplateMetadata, <Matcher>[
          isAuditFinding(owner: .app),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.publicSourceMaps, <Matcher>[
          isAuditFinding(
            impactBytes: isNull,
            title: contains('2 files'),
            detail: allOf(
              contains('main.dart.wasm.map'),
              contains('flutter.js.map'),
            ),
          ),
        ]),
      );
      expect(
        byId,
        containsPair(FindingId.unhashedContent, <Matcher>[
          isAuditFinding(remediation: contains('10-minute')),
        ]),
      );
      expect(
        report.sourceMaps,
        contains(
          isA<SourceMapProbe>()
              .having(
                (SourceMapProbe s) => s.artifactPath,
                'artifactPath',
                'main.dart.wasm',
              )
              .having(
                (SourceMapProbe s) => s.leaksLocalPaths,
                'leaksLocalPaths',
                isTrue,
              ),
        ),
      );
      expect(report.fontAudit?.wireEncoding, 'gzip');
      expect(report.fontAudit?.totalWireBytes, fontGzip.length);

      final skwasm = report.payloadSizes.firstWhere(
        (PayloadSizeEntry e) => e.path == 'canvaskit/skwasm.wasm',
      );
      expect(skwasm.gzipWireBytes, skwasmGzip.length);
      expect(skwasm.brotliWireBytes, isNull);

      final jsonSummary = report.toJson()['summary']! as Map<String, Object?>;
      expect(
        jsonSummary,
        containsPair('total_findings', report.findings.length),
      );
      expect(
        jsonSummary,
        containsPair(
          'actionable_findings',
          (jsonSummary['app_findings']! as int) +
              (jsonSummary['platform_findings']! as int),
        ),
      );
    });

    test('keeps GitHub Pages HTTP 404 failures as app fails and handles HTML '
        'comments, data-lang, and unquoted rel', () async {
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
        ..listen((HttpRequest req) async {
          req.response.headers
            ..set('server', 'GitHub.com')
            ..set('cache-control', 'max-age=600');
          if (req.uri.path == '/' || req.uri.path == '/index.html') {
            req.response.headers.set(
              'content-type',
              'text/html; charset=utf-8',
            );
            req.response.write(
              '<!DOCTYPE html><html data-lang="en"><head> '
              '<!-- <meta name="description" '
              'content="A new Flutter project."> --> '
              '<meta name="viewport" content="width=device-width"> '
              '<link rel=preconnect href=https://www.gstatic.com> '
              '</head><body> '
              '<script src="flutter_bootstrap.js" async></script> '
              '</body></html>',
            );
          } else {
            req.response.headers.removeAll('cache-control');
            req.response.statusCode = 404;
          }
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.hasFailures, isTrue);
      expect(report.cachingPosture, CachingPosture.broken);
      expect(
        report.findings,
        contains(isAuditFinding(id: .hostLockedCacheControl, owner: .platform)),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .bootstrapCacheHeader,
            severity: .fail,
            owner: .app,
          ),
        ),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .missingHtmlLang, owner: .app)),
      );
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .viewportZoomRestriction))),
      );
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .defaultTemplateMetadata))),
      );
    });

    test(
      'ignores malformed sourceMappingURL and respects quoted canvasKitBaseUrl',
      () async {
        final wasmBytes = _buildSyntheticWasm(includeJsStringImport: true);
        const bootstrap = '''
//# sourceMappingURL=http://[::1
_flutter.buildConfig = {
  "engineRevision": "rev123",
  "canvasKitBaseUrl": "/canvaskit/",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    }
  ]
};
''';
        server = await _startFixtureServer(
          wasmBytes: wasmBytes,
          bootstrapJs: bootstrap,
          hashed: false,
          coopCoep: true,
          exposeSourceMap: false,
          serveEngineRuntimes: true,
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(report.buildConfig?.usesGstaticCanvasKitCdn, isFalse);
        expect(
          report.findings,
          isNot(
            contains(
              isAuditFinding().having(
                (AuditFinding f) => f.id,
                'id',
                isIn(const <FindingId>{
                  .unusedLocalCanvasKit,
                  .missingGstaticPreconnect,
                }),
              ),
            ),
          ),
        );
      },
    );

    test('probes orphaned JS and Wasm source maps without sourceMappingURL '
        'and detects /home/ path leaks', () async {
      final mapGetCounts = <String, int>{};
      server = await _startOrphanedSourceMapServer(
        bootstrapJs: _dualBuildBootstrap,
        wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
        mapResponses: const <String, _MapResponse>{
          '/main.dart.wasm.map': (
            contentType: 'application/json',
            body: '{"version":3,"sources":["/home/ci/app/lib/main.dart"]}',
          ),
          '/main.dart.js.map': (
            contentType: 'application/json',
            body: '{"version":3,"mappings":"AAAA"}',
          ),
        },
        mapGetCounts: mapGetCounts,
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.sourceMaps,
        unorderedEquals(<Matcher>[
          _isSourceMapProbe(
            artifactPath: 'main.dart.wasm',
            sourceMappingUrl: 'main.dart.wasm.map',
            reachable: true,
            leaksLocalPaths: true,
            leakedPathPrefix: '/home/',
          ),
          _isSourceMapProbe(
            artifactPath: 'main.dart.js',
            sourceMappingUrl: 'main.dart.js.map',
            reachable: true,
            leaksLocalPaths: false,
          ),
        ]),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .publicSourceMaps,
            severity: .warn,
            owner: .app,
            title: contains('2 files'),
            detail: allOf(
              contains('main.dart.wasm.map'),
              contains('main.dart.js.map'),
              contains('/home/'),
            ),
          ),
        ),
      );
      expect(mapGetCounts, const <String, int>{
        '/main.dart.wasm.map': 1,
        '/main.dart.js.map': 1,
      });
    });

    test(
      'omits speculative 404 source map probes from report.sourceMaps',
      () async {
        final headPaths = <String>[];
        final mapGetCounts = <String, int>{};
        server = await _startOrphanedSourceMapServer(
          bootstrapJs: _dualBuildBootstrap,
          wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
          headPaths: headPaths,
          mapGetCounts: mapGetCounts,
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(
          headPaths,
          containsAll(const <String>[
            '/main.dart.wasm.map',
            '/main.dart.js.map',
          ]),
        );
        expect(mapGetCounts, isEmpty);
        expect(report.sourceMaps, isEmpty);
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .publicSourceMaps))),
        );
      },
    );

    test('strips query and fragment before speculative .map probe', () async {
      const bootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "sub/main.dart.wasm?rev=42#s1",
      "jsSupportRuntimePath": "main.dart.mjs"
    },
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.js?v=1.2.3"
    }
  ]
};
''';
      server = await _startOrphanedSourceMapServer(
        bootstrapJs: bootstrap,
        wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
        mapResponses: const <String, _MapResponse>{
          '/sub/main.dart.wasm.map': (
            contentType: 'application/json',
            body: '{"version":3,"sources":["lib/main.dart"]}',
          ),
          '/main.dart.js.map': (
            contentType: 'application/json',
            body: '{"version":3,"sources":["lib/main.dart"]}',
          ),
        },
      );

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.sourceMaps,
        unorderedEquals(<Matcher>[
          _isSourceMapProbe(
            artifactPath: 'sub/main.dart.wasm?rev=42#s1',
            sourceMappingUrl: 'main.dart.wasm.map',
            resolvedUrl: endsWith('/sub/main.dart.wasm.map'),
            reachable: true,
          ),
          _isSourceMapProbe(
            artifactPath: 'main.dart.js?v=1.2.3',
            sourceMappingUrl: 'main.dart.js.map',
            resolvedUrl: endsWith('/main.dart.js.map'),
            reachable: true,
          ),
        ]),
      );
      expect(
        report.findings,
        contains(isAuditFinding(id: .publicSourceMaps, severity: .warn)),
      );
    });

    test(
      'ignores non-sourcemap HTTP 200 responses for speculative .map probes',
      () async {
        final mapGetCounts = <String, int>{};
        server = await _startOrphanedSourceMapServer(
          bootstrapJs: _dualBuildBootstrap,
          wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
          mapResponses: const <String, _MapResponse>{
            '/main.dart.wasm.map': (
              contentType: 'text/plain',
              body: 'Not found',
            ),
            '/main.dart.js.map': (
              contentType: 'application/json',
              body: '{"error":"not found"}',
            ),
          },
          mapGetCounts: mapGetCounts,
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(mapGetCounts, const <String, int>{
          '/main.dart.wasm.map': 1,
          '/main.dart.js.map': 1,
        });
        expect(report.sourceMaps, isEmpty);
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .publicSourceMaps))),
        );
      },
    );

    test(
      'ignores non-v3 JSON responses containing version and sources keys',
      () async {
        final mapGetCounts = <String, int>{};
        server = await _startOrphanedSourceMapServer(
          bootstrapJs: _dualBuildBootstrap,
          wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
          mapResponses: const <String, _MapResponse>{
            '/main.dart.wasm.map': (
              contentType: 'application/json',
              body: '{"version":"1.0","sources":["lib/main.dart"]}',
            ),
            '/main.dart.js.map': (
              contentType: 'application/json',
              body: '{"version":30,"mappings":"AAAA"}',
            ),
          },
          mapGetCounts: mapGetCounts,
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(mapGetCounts, const <String, int>{
          '/main.dart.wasm.map': 1,
          '/main.dart.js.map': 1,
        });
        expect(report.sourceMaps, isEmpty);
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .publicSourceMaps))),
        );
      },
    );

    test(
      'detects XSSI-prefixed and index-map Source Map v3 speculative probes',
      () async {
        server = await _startOrphanedSourceMapServer(
          bootstrapJs: _dualBuildBootstrap,
          wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
          mapResponses: const <String, _MapResponse>{
            '/main.dart.wasm.map': (
              contentType: 'application/json',
              body:
                  ")]}'\n"
                  '{"version": 3, "sections": '
                  '[{"offset": {"line": 0, "column": 0}, '
                  '"url": "/home/ci/part.map"}]}',
            ),
            '/main.dart.js.map': (
              contentType: 'application/json',
              body:
                  ")]}',\r\n  "
                  '{"version":3,"mappings":"AAAA"}',
            ),
          },
        );

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(
          report.sourceMaps,
          unorderedEquals(<Matcher>[
            _isSourceMapProbe(
              artifactPath: 'main.dart.wasm',
              sourceMappingUrl: 'main.dart.wasm.map',
              reachable: true,
              leaksLocalPaths: true,
              leakedPathPrefix: '/home/',
            ),
            _isSourceMapProbe(
              artifactPath: 'main.dart.js',
              sourceMappingUrl: 'main.dart.js.map',
              reachable: true,
              leaksLocalPaths: false,
            ),
          ]),
        );
        expect(
          report.findings,
          contains(
            isAuditFinding(
              id: .publicSourceMaps,
              severity: .warn,
              title: contains('2 files'),
            ),
          ),
        );
      },
    );

    test('falls back to GET on HEAD 405 for source maps and local canvaskit/ '
        'without false-alarm SZ-02 on CDN builds', () async {
      final getCounts = <String, int>{};
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
        ..listen((HttpRequest req) async {
          final path = req.uri.path;
          if (req.method == 'HEAD') {
            req.response.statusCode = 405;
            await req.response.close();
            return;
          }
          getCounts[path] = (getCounts[path] ?? 0) + 1;
          _writeHeadFallbackFixture(
            req,
            bootstrapJs: _dualBuildBootstrap,
            wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
            jsBody:
                'console.log("ok");\n//# sourceMappingURL=main.dart.js.map\n',
            mapResponses: const <String, _FallbackMapResponse>{
              '/main.dart.js.map': (
                statusCode: 200,
                contentType: 'application/json',
                contentRange: null,
                body: '{"version":3,"sources":["/home/ci/app/lib/main.dart"]}',
              ),
              '/main.dart.wasm.map': (
                statusCode: 206,
                contentType: 'application/json',
                contentRange: 'bytes 0-4095/98765',
                body: '{"version":3,"mappings":"AAAA"}',
              ),
            },
            serveAllCanvaskit: true,
          );
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.sourceMaps,
        unorderedEquals(<Matcher>[
          _isSourceMapProbe(
            artifactPath: 'main.dart.js',
            sourceMappingUrl: 'main.dart.js.map',
            reachable: true,
            statusCode: 200,
            leaksLocalPaths: true,
            leakedPathPrefix: '/home/',
          ),
          _isSourceMapProbe(
            artifactPath: 'main.dart.wasm',
            sourceMappingUrl: 'main.dart.wasm.map',
            reachable: true,
            statusCode: 206,
            contentLengthBytes: 98765,
            leaksLocalPaths: false,
          ),
        ]),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .publicSourceMaps,
            severity: .warn,
            title: contains('2 files'),
            detail: allOf(
              contains('main.dart.js.map'),
              contains('main.dart.wasm.map (98765 bytes)'),
              contains('/home/'),
            ),
          ),
        ),
      );
      expect(
        report.payloadSizes.map((PayloadSizeEntry e) => e.path),
        containsAll(const <String>[
          'canvaskit/skwasm.wasm',
          'canvaskit/canvaskit.wasm',
          'canvaskit/chromium/canvaskit.wasm',
        ]),
      );
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .unusedLocalCanvasKit,
            severity: .info,
            detail: allOf(
              contains('canvaskit/skwasm.wasm'),
              contains('canvaskit/canvaskit.wasm'),
              contains('canvaskit/chromium/canvaskit.wasm'),
            ),
          ),
        ),
      );
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .uncompressedSelfHostedEngine))),
      );
      expect(getCounts['/main.dart.js.map'], 1);
      expect(getCounts['/main.dart.wasm.map'], 1);
    });

    test(
      'falls back on HEAD 501 for self-hosted engine SZ-02 and rejects '
      'non-sourcemap GET fallbacks without falling back on HEAD 404',
      () async {
        final getCounts = <String, int>{};
        const localBootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "useLocalCanvasKit": true,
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
''';
        server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
          ..listen((HttpRequest req) async {
            final path = req.uri.path;
            if (req.method == 'HEAD') {
              req.response.statusCode = path == '/main.dart.wasm.map'
                  ? 404
                  : 501;
              await req.response.close();
              return;
            }
            getCounts[path] = (getCounts[path] ?? 0) + 1;
            _writeHeadFallbackFixture(
              req,
              bootstrapJs: localBootstrap,
              wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
              jsBody:
                  'console.log("ok");\n//# sourceMappingURL=main.dart.js.map\n',
              mapResponses: const <String, _FallbackMapResponse>{
                '/main.dart.js.map': (
                  statusCode: 200,
                  contentType: 'text/html; charset=utf-8',
                  contentRange: null,
                  body: '<html>SPA fallback</html>',
                ),
              },
              serveChromiumOnly: true,
            );
            await req.response.close();
          });

        final auditor = StaticAuditor(allowPrivateIps: true);
        addTearDown(auditor.close);

        final report = await auditor.audit('http://127.0.0.1:${server.port}/');
        expect(
          report.findings,
          contains(
            isAuditFinding(
              id: .uncompressedSelfHostedEngine,
              severity: .warn,
              detail: contains('canvaskit/chromium/canvaskit.wasm'),
              impactBytes: 4096,
            ),
          ),
        );
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .unusedLocalCanvasKit))),
        );
        expect(
          report.findings,
          isNot(contains(isAuditFinding(id: .publicSourceMaps))),
        );
        expect(getCounts.containsKey('/main.dart.wasm.map'), isFalse);
        expect(
          report.sourceMaps,
          contains(
            _isSourceMapProbe(
              artifactPath: 'main.dart.js',
              sourceMappingUrl: 'main.dart.js.map',
              reachable: false,
              statusCode: 200,
            ),
          ),
        );
      },
    );

    test('rejects HTML or error GET responses for self-hosted canvaskit even '
        'after HEAD 200 without Content-Type', () async {
      const localBootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "useLocalCanvasKit": true,
  "builds": [
    {
      "compileTarget": "dart2wasm",
      "renderer": "skwasm",
      "mainWasmPath": "main.dart.wasm",
      "jsSupportRuntimePath": "main.dart.mjs"
    }
  ]
};
''';
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0)
        ..listen((HttpRequest req) async {
          final path = req.uri.path;
          if (path == '/canvaskit/skwasm.wasm' ||
              path == '/canvaskit/canvaskit.wasm') {
            if (req.method == 'HEAD') {
              req.response.statusCode = 200;
            } else if (path == '/canvaskit/skwasm.wasm') {
              req.response.headers.set('content-type', 'text/html');
              req.response.write('<html>${'x' * 2048}</html>');
            } else {
              req.response.statusCode = 404;
            }
            await req.response.close();
            return;
          }
          if (req.method == 'HEAD') {
            req.response.statusCode = 404;
            await req.response.close();
            return;
          }
          _writeHeadFallbackFixture(
            req,
            bootstrapJs: localBootstrap,
            wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
            jsBody: 'console.log("ok");\n',
            mapResponses: const <String, _FallbackMapResponse>{},
          );
          await req.response.close();
        });

      final auditor = StaticAuditor(allowPrivateIps: true);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .uncompressedSelfHostedEngine))),
      );
      expect(
        report.payloadSizes.where((e) => e.kind == 'engine_wasm'),
        isEmpty,
      );
    });

    test('probes > 12 fonts and flags FN-02 only for uncompressed non-WOFF2 '
        'fonts exceeding 1 KiB', () async {
      final fontAssets = <String>[
        for (var i = 0; i < 13; i++) 'fonts/uncompressed_$i.otf',
        'fonts/precompressed.woff2',
        'fonts/compressed.ttf',
      ];
      server = await _startFontCompressionServer(
        fontAssets: fontAssets,
        rawFontSize: 2048,
        compressedPaths: const <String>{'/assets/fonts/compressed.ttf'},
      );

      final auditor = StaticAuditor(allowPrivateIps: true, requireWasm: false);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.fontAudit?.fontAssetCount, 15);
      expect(report.fontAudit?.probedFontCount, 15);
      expect(
        report.findings,
        contains(
          isAuditFinding(
            id: .uncompressedFonts,
            severity: .warn,
            owner: .app,
            category: .fonts,
            detail: allOf(
              contains('13 of 15 probed font asset(s)'),
              contains('26624 bytes'),
              contains('and 9 more'),
            ),
            impactBytes: 13 * 2048,
          ),
        ),
      );
    });

    test('does not emit FN-02 for WOFF/WOFF2, compressed fonts, or tiny '
        'uncompressed fonts <= 1 KiB', () async {
      server = await _startFontCompressionServer(
        fontAssets: const <String>[
          'fonts/precompressed.woff2',
          'fonts/precompressed.woff',
          'fonts/compressed.ttf',
          'fonts/tiny.ttf',
        ],
        rawFontSize: 8192,
        tinyPaths: const <String>{'/assets/fonts/tiny.ttf'},
        compressedPaths: const <String>{'/assets/fonts/compressed.ttf'},
      );

      final auditor = StaticAuditor(allowPrivateIps: true, requireWasm: false);
      addTearDown(auditor.close);

      final report = await auditor.audit('http://127.0.0.1:${server.port}/');
      expect(report.fontAudit?.probedFontCount, 4);
      expect(
        report.findings,
        isNot(contains(isAuditFinding(id: .uncompressedFonts))),
      );
    });

    test('emits SZ-04 for main.dart.js > 1.5 MiB compressed without firing '
        'SZ-01, and stays silent at the 1.5 MiB boundary', () async {
      const threshold = 1536 * 1024;
      server = await _startLargeJsServer(
        bootstrapJs: _jsOnlyBootstrap,
        brotliWireBytes: threshold + 1,
      );

      final auditor = StaticAuditor(allowPrivateIps: true, requireWasm: false);
      addTearDown(auditor.close);

      final overReport = await auditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(
        overReport.findings,
        contains(
          isAuditFinding(
            id: .largeMainJsPayload,
            severity: .warn,
            owner: .app,
            category: .size,
            title: contains('1.50 MiB Brotli'),
            detail: allOf(
              contains('main.dart.js'),
              isNot(contains('JS fallback')),
            ),
            impactBytes: threshold + 1,
          ),
        ),
      );
      expect(
        overReport.findings,
        isNot(contains(isAuditFinding(id: .largeMainWasmPayload))),
      );

      await server.close(force: true);
      server = await _startLargeJsServer(
        bootstrapJs: _jsOnlyBootstrap,
        brotliWireBytes: threshold,
      );
      final boundaryReport = await auditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(
        boundaryReport.findings,
        isNot(contains(isAuditFinding(id: .largeMainJsPayload))),
      );

      await server.close(force: true);
      server = await _startLargeJsServer(
        bootstrapJs: _dualBuildBootstrap,
        wasmBytes: _buildSyntheticWasm(includeJsStringImport: true),
        brotliWireBytes: threshold + 1024,
      );
      final dualReport = await auditor.audit(
        'http://127.0.0.1:${server.port}/',
      );
      expect(
        dualReport.findings,
        contains(
          isAuditFinding(
            id: .largeMainJsPayload,
            severity: .warn,
            detail: contains('JS fallback alongside Wasm target'),
            impactBytes: threshold + 1024,
          ),
        ),
      );
      expect(
        dualReport.findings,
        isNot(contains(isAuditFinding(id: .largeMainWasmPayload))),
      );
    });
  });
}

const String _dualBuildBootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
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
''';

const String _jsOnlyBootstrap = '''
_flutter.buildConfig = {
  "engineRevision": "abc123",
  "builds": [
    {
      "compileTarget": "dart2js",
      "renderer": "canvaskit",
      "mainJsPath": "main.dart.js"
    }
  ]
};
''';

typedef _FallbackMapResponse = ({
  int statusCode,
  String contentType,
  String? contentRange,
  String body,
});

void _writeHeadFallbackFixture(
  HttpRequest req, {
  required String bootstrapJs,
  required Uint8List wasmBytes,
  required String jsBody,
  required Map<String, _FallbackMapResponse> mapResponses,
  bool serveAllCanvaskit = false,
  bool serveChromiumOnly = false,
}) {
  final path = req.uri.path;
  if (path == '/' || path == '/index.html') {
    _writeFixtureIndex(req, coopCoep: true);
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers
      ..set('content-type', 'text/javascript')
      ..set('cache-control', 'no-cache');
    req.response.write(bootstrapJs);
  } else if (path == '/main.dart.wasm') {
    _writeCompressed(req, wasmBytes, 'application/wasm', 'no-cache');
  } else if (path == '/main.dart.mjs') {
    _writeCompressed(
      req,
      utf8.encode('export const ok = 1; // ${'x' * 2048}'),
      'text/javascript',
      'no-cache',
    );
  } else if (path == '/main.dart.js') {
    _writeCompressed(
      req,
      utf8.encode('$jsBody// ${'x' * 2048}'),
      'text/javascript',
      'no-cache',
    );
  } else if (mapResponses.containsKey(path)) {
    final entry = mapResponses[path]!;
    req.response.statusCode = entry.statusCode;
    req.response.headers.set('content-type', entry.contentType);
    if (entry.contentRange != null) {
      req.response.headers.set('content-range', entry.contentRange!);
    }
    req.response.add(utf8.encode(entry.body));
  } else if (serveAllCanvaskit &&
      (path == '/canvaskit/skwasm.wasm' ||
          path == '/canvaskit/canvaskit.wasm' ||
          path == '/canvaskit/chromium/canvaskit.wasm')) {
    req.response.headers.set('content-type', 'application/wasm');
    req.response.add(Uint8List(4096));
  } else if (serveChromiumOnly &&
      path == '/canvaskit/chromium/canvaskit.wasm') {
    req.response.headers.set('content-type', 'application/wasm');
    req.response.add(Uint8List(4096));
  } else {
    req.response
      ..statusCode = 404
      ..headers.set('cache-control', 'no-cache');
  }
}

Future<HttpServer> _startFontCompressionServer({
  required List<String> fontAssets,
  required int rawFontSize,
  Set<String> compressedPaths = const <String>{},
  Set<String> tinyPaths = const <String>{},
}) async {
  final fontManifest = jsonEncode(<Map<String, Object>>[
    <String, Object>{
      'family': 'Custom',
      'fonts': <Map<String, String>>[
        for (final asset in fontAssets) <String, String>{'asset': asset},
      ],
    },
  ]);
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest req) async {
    final path = req.uri.path;
    if (path == '/' || path == '/index.html') {
      _writeFixtureIndex(req, coopCoep: true);
    } else if (path == '/flutter_bootstrap.js') {
      req.response.headers
        ..set('content-type', 'text/javascript')
        ..set('cache-control', 'no-cache');
      req.response.write(_jsOnlyBootstrap);
    } else if (path == '/main.dart.js') {
      _writeCompressed(
        req,
        utf8.encode('console.log("ok"); // ${'x' * 2048}'),
        'text/javascript',
        'no-cache',
      );
    } else if (path == '/assets/FontManifest.json') {
      req.response.headers
        ..set('content-type', 'application/json')
        ..set('cache-control', 'no-cache');
      req.response.write(fontManifest);
    } else if (path.startsWith('/assets/fonts/')) {
      final size = tinyPaths.contains(path) ? 512 : rawFontSize;
      final contentType = path.endsWith('.woff2')
          ? 'font/woff2'
          : path.endsWith('.woff')
          ? 'font/woff'
          : 'font/ttf';
      if (compressedPaths.contains(path)) {
        _writeCompressed(req, Uint8List(size), contentType, 'no-cache');
      } else {
        req.response.headers
          ..set('content-type', contentType)
          ..set('cache-control', 'no-cache');
        req.response.add(Uint8List(size));
      }
    } else {
      req.response
        ..statusCode = 404
        ..headers.set('cache-control', 'no-cache');
    }
    await req.response.close();
  });
  return server;
}

Future<HttpServer> _startLargeJsServer({
  required String bootstrapJs,
  required int brotliWireBytes,
  Uint8List? wasmBytes,
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final jsDecoded = utf8.encode('console.log("large"); // ${'x' * 2048}');
  final fakeBrPayload = Uint8List(brotliWireBytes);
  server.listen((HttpRequest req) async {
    final path = req.uri.path;
    final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
    if (path == '/' || path == '/index.html') {
      _writeFixtureIndex(req, coopCoep: true);
    } else if (path == '/flutter_bootstrap.js') {
      req.response.headers
        ..set('content-type', 'text/javascript')
        ..set('cache-control', 'no-cache');
      req.response.write(bootstrapJs);
    } else if (path == '/main.dart.js') {
      req.response.headers
        ..set('content-type', 'text/javascript')
        ..set('cache-control', 'no-cache')
        ..set('vary', 'Accept-Encoding');
      if (accept.contains('br')) {
        req.response.headers.set('content-encoding', 'br');
        req.response.add(fakeBrPayload);
      } else if (accept.contains('gzip')) {
        req.response.headers.set('content-encoding', 'gzip');
        req.response.add(gzip.encode(jsDecoded));
      } else {
        req.response.add(jsDecoded);
      }
    } else if (wasmBytes != null && path == '/main.dart.wasm') {
      _writeCompressed(req, wasmBytes, 'application/wasm', 'no-cache');
    } else if (wasmBytes != null && path == '/main.dart.mjs') {
      _writeCompressed(
        req,
        utf8.encode('export const ok = 1; // ${'x' * 2048}'),
        'text/javascript',
        'no-cache',
      );
    } else {
      req.response
        ..statusCode = 404
        ..headers.set('cache-control', 'no-cache');
    }
    await req.response.close();
  });
  return server;
}

typedef _MapResponse = ({String contentType, String body});

TypeMatcher<SourceMapProbe> _isSourceMapProbe({
  String? artifactPath,
  String? sourceMappingUrl,
  Object? resolvedUrl,
  bool? reachable,
  int? statusCode,
  int? contentLengthBytes,
  bool? leaksLocalPaths,
  Object? leakedPathPrefix,
}) {
  var matcher = isA<SourceMapProbe>();
  if (artifactPath != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.artifactPath,
      'artifactPath',
      artifactPath,
    );
  }
  if (sourceMappingUrl != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.sourceMappingUrl,
      'sourceMappingUrl',
      sourceMappingUrl,
    );
  }
  if (resolvedUrl != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.resolvedUrl,
      'resolvedUrl',
      resolvedUrl,
    );
  }
  if (reachable != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.reachable,
      'reachable',
      reachable,
    );
  }
  if (statusCode != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.statusCode,
      'statusCode',
      statusCode,
    );
  }
  if (contentLengthBytes != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.contentLengthBytes,
      'contentLengthBytes',
      contentLengthBytes,
    );
  }
  if (leaksLocalPaths != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.leaksLocalPaths,
      'leaksLocalPaths',
      leaksLocalPaths,
    );
  }
  if (leakedPathPrefix != null) {
    matcher = matcher.having(
      (SourceMapProbe s) => s.leakedPathPrefix,
      'leakedPathPrefix',
      leakedPathPrefix,
    );
  }
  return matcher;
}

Future<HttpServer> _startOrphanedSourceMapServer({
  required String bootstrapJs,
  required Uint8List wasmBytes,
  Map<String, _MapResponse> mapResponses = const <String, _MapResponse>{},
  List<String>? headPaths,
  Map<String, int>? mapGetCounts,
}) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen(
    (HttpRequest req) => _handleOrphanedMapRequest(
      req,
      bootstrapJs: bootstrapJs,
      wasmBytes: wasmBytes,
      mapResponses: mapResponses,
      headPaths: headPaths,
      mapGetCounts: mapGetCounts,
    ),
  );
  return server;
}

Future<void> _handleOrphanedMapRequest(
  HttpRequest req, {
  required String bootstrapJs,
  required Uint8List wasmBytes,
  required Map<String, _MapResponse> mapResponses,
  required List<String>? headPaths,
  required Map<String, int>? mapGetCounts,
}) async {
  final path = req.uri.path;
  if (req.method == 'HEAD') {
    headPaths?.add(path);
  }
  if (path == '/' || path == '/index.html') {
    _writeFixtureIndex(req, coopCoep: true);
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers.set('content-type', 'text/javascript');
    req.response.write(bootstrapJs);
  } else if (path.endsWith('.wasm')) {
    req.response.headers.set('content-type', 'application/wasm');
    req.response.add(wasmBytes);
  } else if (path.endsWith('.js') || path.endsWith('.mjs')) {
    req.response.headers.set('content-type', 'text/javascript');
    req.response.write('export const ok = 1;');
  } else if (req.uri.query.isEmpty && mapResponses.containsKey(path)) {
    final entry = mapResponses[path]!;
    final bodyBytes = utf8.encode(entry.body);
    req.response.headers.set('content-type', entry.contentType);
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = bodyBytes.length;
    } else {
      mapGetCounts?[path] = (mapGetCounts[path] ?? 0) + 1;
      req.response.add(bodyBytes);
    }
  } else {
    req.response.statusCode = 404;
  }
  await req.response.close();
}

Future<void> _handleGitHubPagesGzipRequest(
  HttpRequest req, {
  required String bootstrap,
  required Uint8List wasmBytes,
  required List<int> fontRaw,
  required List<int> skwasmRaw,
  required List<int> skwasmGzip,
}) async {
  final path = req.uri.path;
  final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
  req.response.headers
    ..set('server', 'GitHub.com')
    ..set('cache-control', 'max-age=600');
  if (path == '/' || path == '/index.html') {
    req.response.headers.set('content-type', 'text/html; charset=utf-8');
    req.response.write(
      '<!DOCTYPE html><html><head> '
      '<meta name="description" content="A new Flutter project."> '
      '</head><body> '
      '<script src="flutter_bootstrap.js" async></script></body></html>',
    );
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers.set('content-type', 'text/javascript');
    req.response.write(bootstrap);
  } else if (path == '/main.dart.wasm') {
    _writeGzipOnly(req, wasmBytes, 'application/wasm', accept);
  } else if (path == '/main.dart.mjs') {
    _writeGzipOnly(
      req,
      utf8.encode('export const ok = 1; // ${'x' * 2048}'),
      'text/javascript',
      accept,
    );
  } else if (path == '/canvaskit/skwasm.wasm') {
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = skwasmRaw.length;
    } else if (accept.contains('gzip')) {
      req.response.headers.set('content-encoding', 'gzip');
      req.response.add(skwasmGzip);
    } else {
      req.response.add(skwasmRaw);
    }
  } else if (path == '/assets/FontManifest.json') {
    req.response.headers.set('content-type', 'application/json');
    req.response.write(
      jsonEncode(<Map<String, Object>>[
        <String, Object>{
          'family': 'Demo',
          'fonts': <Map<String, String>>[
            <String, String>{'asset': 'fonts/demo.ttf'},
          ],
        },
      ]),
    );
  } else if (path == '/assets/fonts/demo.ttf') {
    _writeGzipOnly(req, fontRaw, 'font/ttf', accept);
  } else if (path == '/main.dart.wasm.map' || path == '/flutter.js.map') {
    final body = utf8.encode(
      path == '/main.dart.wasm.map'
          ? '{"version":3,"sources":["file:///Users/dev/app.dart"]}'
          : '{"version":3,"sources":["flutter.js"]}',
    );
    req.response.headers.set('content-type', 'application/json');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = body.length;
    } else {
      req.response.add(body);
    }
  } else {
    req.response.headers.removeAll('cache-control');
    req.response.statusCode = 404;
  }
  await req.response.close();
}

void _writeGzipOnly(
  HttpRequest req,
  List<int> rawBytes,
  String contentType,
  String accept,
) {
  req.response.headers.set('content-type', contentType);
  if (accept.contains('gzip')) {
    req.response.headers.set('content-encoding', 'gzip');
    req.response.add(gzip.encode(rawBytes));
  } else {
    req.response.add(rawBytes);
  }
}

final class const _FixtureServerConfig({
  required final Uint8List wasmBytes,
  required final String bootstrapJs,
  required final String fontManifestJson,
  required final String wasmPath,
  required final String mjsPath,
  required final String jsPath,
  required final String fontManifestPath,
  required final String assetManifestPath,
  required final String cacheHeader,
  required final bool coopCoep,
  required final bool exposeSourceMap,
  required final bool brotliOnly,
  required final bool serveEngineRuntimes,
  required final bool htmlFallbackFonts,
});

Future<void> _handleFixtureRequest(
  _FixtureServerConfig config,
  HttpRequest req,
) async {
  final path = req.uri.path;
  if (path == '/' || path == '/index.html') {
    if (req.headers.value('if-none-match') == '"idx-v1"') {
      req.response.statusCode = 304;
      await req.response.close();
      return;
    }
    _writeFixtureIndex(req, coopCoep: config.coopCoep);
  } else if (path == '/flutter_bootstrap.js') {
    req.response.headers
      ..set('content-type', 'text/javascript')
      ..set('cache-control', 'max-age=0, must-revalidate');
    req.response.write(config.bootstrapJs);
  } else if (path == config.wasmPath) {
    _writeCompressed(
      req,
      config.wasmBytes,
      'application/wasm',
      config.cacheHeader,
      brotliOnly: config.brotliOnly,
    );
  } else if (path == config.mjsPath || path == config.jsPath) {
    _writeCompressed(
      req,
      utf8.encode('export const ok = 1; // ${'x' * 2048}'),
      'text/javascript',
      config.cacheHeader,
      brotliOnly: config.brotliOnly,
    );
  } else if (!_tryWriteFixtureSecondary(config, req, path)) {
    req.response
      ..statusCode = 404
      ..headers.set('cache-control', 'no-cache');
  }
  await req.response.close();
}

void _writeFixtureIndex(HttpRequest req, {required bool coopCoep}) {
  req.response.headers
    ..set('content-type', 'text/html; charset=utf-8')
    ..set('cache-control', 'max-age=0, must-revalidate')
    ..set('etag', '"idx-v1"');
  if (coopCoep) {
    req.response.headers
      ..set('cross-origin-opener-policy', 'same-origin')
      ..set('cross-origin-embedder-policy', 'credentialless');
  }
  req.response.write(
    '<!DOCTYPE html><html><body> '
    '<script src="flutter_bootstrap.js" async></script></body></html>',
  );
}

bool _tryWriteFixtureSecondary(
  _FixtureServerConfig config,
  HttpRequest req,
  String path,
) {
  if (config.serveEngineRuntimes && path == '/canvaskit/skwasm.wasm') {
    final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = accept.contains('gzip')
          ? 1500
          : 4096;
      if (accept.contains('gzip')) {
        req.response.headers.set('content-encoding', 'gzip');
      }
    } else {
      req.response.headers.set('content-encoding', 'br');
      req.response.add(Uint8List(1024));
    }
    return true;
  }
  if (config.serveEngineRuntimes && path == '/canvaskit/canvaskit.wasm') {
    req.response.headers.set('content-type', 'application/wasm');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = 8192;
    } else {
      req.response.add(Uint8List(8192));
    }
    return true;
  }
  if (path == config.assetManifestPath || path == config.fontManifestPath) {
    req.response.headers
      ..set('content-type', 'application/json')
      ..set('cache-control', config.cacheHeader);
    req.response.write(
      path == config.assetManifestPath
          ? '{"assets":[]}'
          : config.fontManifestJson,
    );
    return true;
  }
  if (path.startsWith('/assets/fonts/font_')) {
    if (config.htmlFallbackFonts) {
      req.response.headers.set('content-type', 'text/html; charset=utf-8');
      req.response.write('<html>SPA fallback</html>');
    } else {
      _writeCompressed(
        req,
        Uint8List(2048),
        'font/ttf',
        config.cacheHeader,
        brotliOnly: config.brotliOnly,
      );
    }
    return true;
  }
  if (config.exposeSourceMap && path.endsWith('.wasm.map')) {
    final mapBody = utf8.encode(
      '{"version":3,"sources":["file:///Users/dev/app/lib/main.dart"]}',
    );
    req.response.headers.set('content-type', 'application/json');
    if (req.method == 'HEAD') {
      req.response.headers.contentLength = 8192;
    } else {
      req.response.add(mapBody);
    }
    return true;
  }
  return false;
}

Future<HttpServer> _startFixtureServer({
  required Uint8List wasmBytes,
  required String bootstrapJs,
  required bool hashed,
  required bool coopCoep,
  required bool exposeSourceMap,
  int fontCount = 1,
  bool brotliOnly = false,
  bool serveEngineRuntimes = false,
  bool htmlFallbackFonts = false,
}) async {
  final fontEntries = <Map<String, Object>>[
    for (var i = 0; i < fontCount; i++)
      <String, Object>{
        'family': 'Font$i',
        'fonts': <Map<String, String>>[
          <String, String>{'asset': 'fonts/font_$i.ttf'},
        ],
      },
  ];
  final config = _FixtureServerConfig(
    wasmBytes: wasmBytes,
    bootstrapJs: bootstrapJs,
    fontManifestJson: jsonEncode(fontEntries),
    wasmPath: hashed ? '/main.dart.5f77f974.wasm' : '/main.dart.wasm',
    mjsPath: hashed ? '/main.dart.db41cfdb.mjs' : '/main.dart.mjs',
    jsPath: hashed ? '/main.dart.785ea741.js' : '/main.dart.js',
    fontManifestPath: hashed
        ? '/assets/FontManifest.e5f60718.json'
        : '/assets/FontManifest.json',
    assetManifestPath: hashed
        ? '/assets/AssetManifest.bin.10579154.json'
        : '/assets/AssetManifest.bin.json',
    cacheHeader: hashed
        ? 'public, max-age=31536000, immutable'
        : 'max-age=0, must-revalidate',
    coopCoep: coopCoep,
    exposeSourceMap: exposeSourceMap,
    brotliOnly: brotliOnly,
    serveEngineRuntimes: serveEngineRuntimes,
    htmlFallbackFonts: htmlFallbackFonts,
  );

  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen((HttpRequest req) => _handleFixtureRequest(config, req));
  return server;
}

void _writeCompressed(
  HttpRequest req,
  List<int> rawBytes,
  String contentType,
  String cacheControl, {
  bool brotliOnly = false,
}) {
  final accept = (req.headers.value('accept-encoding') ?? '').toLowerCase();
  req.response.headers
    ..set('content-type', contentType)
    ..set('cache-control', cacheControl)
    ..set('vary', 'Accept-Encoding');
  if (!brotliOnly && accept.contains('gzip')) {
    req.response.headers.set('content-encoding', 'gzip');
    req.response.add(gzip.encode(rawBytes));
  } else if (accept.contains('br')) {
    req.response.headers.set('content-encoding', 'br');
    req.response.add(rawBytes.take(rawBytes.length ~/ 2 + 1).toList());
  } else {
    req.response.add(rawBytes);
  }
}

Uint8List _buildSyntheticWasm({
  required bool includeJsStringImport,
  bool includeJsTagImport = false,
  int nameSectionBytes = 0,
  bool strippedModuleNameStub = false,
  String? sourceMappingUrl,
  List<String> importedStrings = const <String>[],
}) {
  final out = BytesBuilder()
    ..add(const <int>[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  final imports = BytesBuilder();
  var importCount = 0;
  if (includeJsStringImport) {
    importCount++;
    _writeName(imports, 'wasm:js-string');
    _writeName(imports, 'concat');
    imports
      ..addByte(0x00)
      ..addByte(0x00);
  }
  if (includeJsTagImport) {
    importCount++;
    _writeName(imports, 'env');
    _writeName(imports, 'jsTag');
    imports
      ..addByte(0x04)
      ..addByte(0x00)
      ..addByte(0x00);
  }
  for (final s in importedStrings) {
    importCount++;
    _writeName(imports, '');
    _writeName(imports, s);
    imports
      ..addByte(0x03)
      ..addByte(0x6f)
      ..addByte(0x00);
  }
  if (importCount > 0) {
    final payload = BytesBuilder()
      ..add(_encodeUleb128(importCount))
      ..add(imports.takeBytes());
    _writeSection(out, 2, payload.takeBytes());
  }

  if (strippedModuleNameStub) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('name'))
      ..add(const <int>[0x00, 0x02, 0x01, 0x4D]);
    _writeSection(out, 0, payload.takeBytes());
  } else if (nameSectionBytes > 0) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('name'))
      ..add(Uint8List(nameSectionBytes));
    _writeSection(out, 0, payload.takeBytes());
  }

  if (sourceMappingUrl != null) {
    final payload = BytesBuilder()
      ..add(_encodeNameBytes('sourceMappingURL'))
      ..add(_encodeNameBytes(sourceMappingUrl));
    _writeSection(out, 0, payload.takeBytes());
  }

  return out.takeBytes();
}

void _writeSection(BytesBuilder out, int id, Uint8List payload) {
  out
    ..addByte(id)
    ..add(_encodeUleb128(payload.length))
    ..add(payload);
}

void _writeName(BytesBuilder out, String value) {
  out.add(_encodeNameBytes(value));
}

Uint8List _encodeNameBytes(String value) {
  final encoded = utf8.encode(value);
  return (BytesBuilder()
        ..add(_encodeUleb128(encoded.length))
        ..add(encoded))
      .takeBytes();
}

List<int> _encodeUleb128(int value) {
  final bytes = <int>[];
  var v = value;
  do {
    var byte = v & 0x7f;
    v >>= 7;
    if (v != 0) byte |= 0x80;
    bytes.add(byte);
  } while (v != 0);
  return bytes;
}
