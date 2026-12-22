@TestOn('vm')
library;

import 'dart:convert';

import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:flutter_web_audit/src/caching_scale.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'src/finding_matchers.dart';

void main() {
  group('CachingHeaderGrader', () {
    test('grades canonical hashed deployment as optimal with CH-OK', () async {
      final report = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'no-cache',
      );
      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: true,
      );
      expect(result.posture, CachingPosture.optimal);
      expect(
        result.findings,
        contains(isAuditFinding(id: .cachingOk, severity: .ok)),
      );
      expect(
        result.findings,
        isNot(
          contains(
            isAuditFinding(category: .caching).having(
              (AuditFinding f) => f.severity,
              'severity',
              isNot(FindingSeverity.ok),
            ),
          ),
        ),
      );
    });

    test('keeps optimal posture for JS-only build with W-01 warning', () async {
      final report = await _analyzeSite(
        hashed: true,
        includeWasm: false,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'no-cache',
      );
      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: true,
      );
      expect(result.posture, CachingPosture.optimal);
      final w01 = result.findings.singleWhere(
        (AuditFinding f) => f.id == .wasmBuildTarget,
      );
      expect(
        w01,
        isAuditFinding(
          category: .build,
          severity: .warn,
          title: 'WebAssembly (dart2wasm) build target not detected',
        ),
      );
      expect(result.findings, contains(isAuditFinding(id: .cachingOk)));
    });

    test('uses human-readable titles for ok W-01 findings', () async {
      final wasmReport = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'no-cache',
      );
      final wasmResult = const CachingHeaderGrader().grade(
        checkReport: wasmReport,
        usesContentHash: true,
      );
      final wasmW01 = wasmResult.findings.singleWhere(
        (AuditFinding f) => f.id == FindingId.wasmBuildTarget,
      );
      expect(wasmW01.title, 'WebAssembly (dart2wasm) build target detected');

      final jsAllowedReport = await _analyzeSite(
        hashed: true,
        includeWasm: false,
        requireWasm: false,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'no-cache',
      );
      final jsAllowedResult = const CachingHeaderGrader().grade(
        checkReport: jsAllowedReport,
        usesContentHash: true,
      );
      final jsAllowedW01 = jsAllowedResult.findings.singleWhere(
        (AuditFinding f) => f.id == FindingId.wasmBuildTarget,
      );
      expect(jsAllowedW01.title, 'JS-only build target allowed (--no-wasm)');
    });

    test('collapses GitHub Pages max-age=600 with content-hash into single '
        'optimizable CH-HOST-01 info finding', () async {
      final report = await _analyzeSite(
        hashed: true,
        includePrecacheManifest: true,
        extraHeaders: const <String, String>{'server': 'GitHub.com'},
        rootCacheControl: 'max-age=600',
        hashedCacheControl: 'max-age=600',
      );
      expect(report.detectedPlatform, HostPlatform.githubPages);

      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: true,
      );
      expect(result.posture, CachingPosture.optimizable);
      final hostFindings = result.findings
          .where((AuditFinding f) => f.id == .hostLockedCacheControl)
          .toList();
      expect(hostFindings, <Matcher>[
        isAuditFinding(
          severity: .info,
          owner: .platform,
          title: contains('functional but optimizable'),
          detail: allOf(
            contains('index.html'),
            contains('flutter_bootstrap.js'),
            contains('main.dart.5f77f974.wasm'),
            contains('precache_manifest.json'),
          ),
        ),
      ]);
      expect(
        result.findings,
        isNot(
          contains(
            isAuditFinding().having(
              (AuditFinding f) => f.id,
              'id',
              isIn(const <FindingId>{
                .indexCacheHeader,
                .bootstrapCacheHeader,
                .hashedAssetCacheHeader,
                .hashedManifestCacheHeader,
                .mutableAssetCacheHeader,
                .cachingOk,
              }),
            ),
          ),
        ),
      );

      final strict = const CachingHeaderGrader(strictContentHash: true)
          .grade(checkReport: report, usesContentHash: true);
      expect(strict.posture, CachingPosture.broken);
      final strictHost = strict.findings.singleWhere(
        (AuditFinding f) => f.id == .hostLockedCacheControl,
      );
      expect(strictHost, isAuditFinding(severity: .fail, owner: .platform));
    });

    test('collapses unhashed GitHub Pages max-age=600 into single suboptimal '
        'CH-HOST-01 warn finding', () async {
      final report = await _analyzeSite(
        hashed: false,
        extraHeaders: const <String, String>{'server': 'GitHub.com'},
        rootCacheControl: 'max-age=600',
        hashedCacheControl: 'max-age=600',
      );
      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: false,
      );
      expect(result.posture, CachingPosture.suboptimal);
      final host = result.findings.singleWhere(
        (AuditFinding f) => f.id == .hostLockedCacheControl,
      );
      expect(
        host,
        isAuditFinding(
          severity: .warn,
          owner: .platform,
          detail: contains('not broken'),
        ),
      );
      expect(
        result.findings,
        contains(isAuditFinding(id: .unhashedContent, severity: .info)),
      );
    });

    test(
      'does not hide misconfigured proxy cache poisoning behind GitHub Pages '
      'CH-HOST-01',
      () async {
        final report = await _analyzeSite(
          hashed: true,
          extraHeaders: const <String, String>{'server': 'GitHub.com'},
          rootCacheControl: 'public, max-age=86400, immutable',
          hashedCacheControl: 'max-age=600',
        );
        final result = const CachingHeaderGrader().grade(
          checkReport: report,
          usesContentHash: true,
        );
        expect(result.posture, CachingPosture.broken);
        final f01 = result.findings.singleWhere(
          (AuditFinding f) => f.id == .indexCacheHeader,
        );
        expect(
          f01,
          isAuditFinding(
            severity: .fail,
            owner: .app,
            title: contains('Cache poisoning'),
          ),
        );
      },
    );

    test(
      'grades generic host short hashed-build entrypoint TTL, 1-day hashed '
      'assets, and missing immutable as optimizable without alarmist copy',
      () async {
        final report1 = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=300',
          hashedCacheControl: 'public, max-age=86400',
          notFoundCacheControl: 'no-cache',
        );
        final res1 = const CachingHeaderGrader().grade(
          checkReport: report1,
          usesContentHash: true,
        );
        expect(res1.posture, CachingPosture.optimizable);
        expect(
          res1.findings.where((AuditFinding f) => f.category == .caching),
          everyElement(
            isAuditFinding(
              severity: .info,
              detail: allOf(
                isNot(contains('"null"')),
                isNot(contains('Risky')),
              ),
            ),
          ),
        );

        final report2 = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000',
          notFoundCacheControl: 'no-cache',
        );
        final res2 = const CachingHeaderGrader().grade(
          checkReport: report2,
          usesContentHash: true,
        );
        expect(res2.posture, CachingPosture.optimizable);
        final f03 = res2.findings.singleWhere(
          (AuditFinding f) => f.id == .hashedAssetCacheHeader,
        );
        expect(
          f03,
          isAuditFinding(
            severity: .info,
            title: contains('immutable'),
            detail: contains('RFC 8246'),
          ),
        );
      },
    );

    test(
      'grades hashed assets with no-store, private, max-age=0, or very short '
      'TTL as suboptimal',
      () async {
        for (final header in <String>[
          'no-store',
          'no-cache',
          'private, max-age=31536000, immutable',
          'max-age=0',
          'public, max-age=120',
          '',
        ]) {
          final report = await _analyzeSite(
            hashed: true,
            rootCacheControl: 'max-age=0, must-revalidate',
            hashedCacheControl: header,
            notFoundCacheControl: 'no-cache',
          );
          final result = const CachingHeaderGrader().grade(
            checkReport: report,
            usesContentHash: true,
          );
          expect(
            result.posture,
            CachingPosture.suboptimal,
            reason: 'Expected suboptimal for hashed Cache-Control "$header"',
          );
          final f03 = result.findings.singleWhere(
            (AuditFinding f) => f.id == FindingId.hashedAssetCacheHeader,
          );
          expect(f03.severity, FindingSeverity.warn);
        }
      },
    );

    test(
      'grades Firebase Hosting default max-age=3600 as suboptimal by default '
      'and broken under strictContentHash, and F-12 edge pass as optimizable',
      () async {
        final fbDefault = await _analyzeSite(
          hashed: true,
          extraHeaders: const <String, String>{
            'vary': 'x-fh-requested-host, accept-encoding',
          },
          rootCacheControl: 'max-age=3600',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        expect(fbDefault.detectedPlatform, HostPlatform.firebase);

        final normal = const CachingHeaderGrader().grade(
          checkReport: fbDefault,
          usesContentHash: true,
        );
        expect(normal.posture, CachingPosture.suboptimal);
        final f01 = normal.findings.singleWhere(
          (AuditFinding f) => f.id == .indexCacheHeader,
        );
        expect(
          f01,
          isAuditFinding(
            severity: .warn,
            remediation: contains('firebase.json'),
          ),
        );

        final strict = const CachingHeaderGrader(strictContentHash: true)
            .grade(checkReport: fbDefault, usesContentHash: true);
        expect(strict.posture, CachingPosture.broken);
        final strictF01 = strict.findings.singleWhere(
          (AuditFinding f) => f.id == .indexCacheHeader,
        );
        expect(
          strictF01,
          isAuditFinding(
            severity: .fail,
            title: contains('Strict --content-hash'),
          ),
        );

        final fbNoCache = await _analyzeSite(
          hashed: true,
          extraHeaders: const <String, String>{
            'vary': 'x-fh-requested-host, accept-encoding',
          },
          rootCacheControl: 'no-cache',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        final f12Res = const CachingHeaderGrader().grade(
          checkReport: fbNoCache,
          usesContentHash: true,
        );
        expect(f12Res.posture, CachingPosture.optimizable);
        final f12 = f12Res.findings.singleWhere(
          (AuditFinding f) => f.id == FindingId.firebaseFastlyCachePass,
        );
        expect(f12.severity, FindingSeverity.info);
      },
    );

    test('grades mutable immutable, > 1h TTL, CDN-Cache-Control, and s-maxage '
        'poisoning as broken', () async {
      final cases = <(String, String?, String?)>[
        ('public, max-age=300, immutable', null, null),
        ('public, max-age=7200', null, null),
        ('max-age=0, s-maxage=7200', null, null),
        ('max-age=0, must-revalidate', 'max-age=86400', null),
        ('max-age=0, must-revalidate', null, 'max-age=7200'),
      ];
      for (final (cc, cdnCc, surrogate) in cases) {
        final report = await _analyzeSite(
          hashed: true,
          rootCacheControl: cc,
          rootExtraHeaders: <String, String>{
            'cdn-cache-control': ?cdnCc,
            'surrogate-control': ?surrogate,
          },
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        final result = const CachingHeaderGrader().grade(
          checkReport: report,
          usesContentHash: true,
        );
        expect(
          result.posture,
          CachingPosture.broken,
          reason: 'Expected broken for ($cc, $cdnCc, $surrogate)',
        );
        final f01 = result.findings.singleWhere(
          (AuditFinding f) => f.id == FindingId.indexCacheHeader,
        );
        expect(f01.severity, FindingSeverity.fail);
      }
    });

    test('grades F-06 negative 404 caching across severity tiers', () async {
      final short404 = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'max-age=30',
      );
      expect(
        const CachingHeaderGrader()
            .grade(checkReport: short404, usesContentHash: true)
            .posture,
        CachingPosture.suboptimal,
      );

      final unhashedHour404 = await _analyzeSite(
        hashed: false,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'max-age=0, must-revalidate',
        notFoundCacheControl: 'max-age=3600',
      );
      expect(
        const CachingHeaderGrader()
            .grade(checkReport: unhashedHour404, usesContentHash: false)
            .posture,
        CachingPosture.suboptimal,
      );

      final hashedHour404 = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'max-age=3600',
      );
      expect(
        const CachingHeaderGrader()
            .grade(checkReport: hashedHour404, usesContentHash: true)
            .posture,
        CachingPosture.broken,
      );

      final immutable404 = await _analyzeSite(
        hashed: false,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'max-age=0, must-revalidate',
        notFoundCacheControl: 'public, max-age=31536000, immutable',
      );
      expect(
        const CachingHeaderGrader()
            .grade(checkReport: immutable404, usesContentHash: false)
            .posture,
        CachingPosture.broken,
      );
    });

    test(
      'grades missing Cache-Control, missing ETag/Last-Modified, and missing '
      'Vary: Accept-Encoding as suboptimal',
      () async {
        final missingCc = await _analyzeSite(
          hashed: true,
          rootCacheControl: '',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        expect(
          const CachingHeaderGrader()
              .grade(checkReport: missingCc, usesContentHash: true)
              .posture,
          CachingPosture.suboptimal,
        );

        final missingEtag = await _analyzeSite(
          hashed: true,
          includeEtag: false,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        expect(
          const CachingHeaderGrader()
              .grade(checkReport: missingEtag, usesContentHash: true)
              .posture,
          CachingPosture.suboptimal,
        );

        final missingVary = await _analyzeSite(
          hashed: true,
          includeVary: false,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        expect(
          const CachingHeaderGrader()
              .grade(checkReport: missingVary, usesContentHash: true)
              .posture,
          CachingPosture.suboptimal,
        );
      },
    );

    test('keeps SPA fallback F-05 and MIME M-01 failures broken/failing and '
        'separates mixed hashed vs unhashed F-03 reasons', () async {
      final spaReport = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        spaFallbackOnMissing: true,
      );
      final spaRes = const CachingHeaderGrader().grade(
        checkReport: spaReport,
        usesContentHash: true,
      );
      expect(spaRes.posture, CachingPosture.broken);
      expect(
        spaRes.findings,
        contains(isAuditFinding(id: .spaRewritePoisoning, severity: .fail)),
      );

      final mixedReport = CheckReport(
        detectedPlatform: HostPlatform.generic,
        findings: const <CheckFinding>[
          CheckFinding(
            ruleId: FindingId.hashedAssetCacheHeader,
            severity: Severity.fail,
            path: 'main.dart.5f77f974.wasm',
            message: 'Hashed asset uncached',
          ),
          CheckFinding(
            ruleId: FindingId.hashedAssetCacheHeader,
            severity: Severity.fail,
            path: 'main.dart.js',
            message: 'Unhashed asset cached',
          ),
        ],
        artifacts: UrlCheckArtifacts(
          baseUri: Uri.parse('https://example.test/'),
          assetResponses: <String, http.Response>{
            'main.dart.5f77f974.wasm': http.Response(
              '',
              200,
              headers: const <String, String>{'cache-control': 'no-store'},
            ),
            'main.dart.js': http.Response(
              '',
              200,
              headers: const <String, String>{'cache-control': 'max-age=600'},
            ),
          },
          hasHashedAssets: true,
        ),
      );
      final mixedRes = const CachingHeaderGrader().grade(
        checkReport: mixedReport,
        usesContentHash: true,
      );
      final f03Findings = mixedRes.findings
          .where((AuditFinding f) => f.id == .hashedAssetCacheHeader)
          .toList();
      expect(
        f03Findings,
        unorderedEquals(<Matcher>[
          isAuditFinding(title: contains('caching disabled or private')),
          isAuditFinding(title: contains('Suboptimal Cache-Control')),
        ]),
      );
    });

    test('handles synthetic CheckReport without artifacts gracefully', () {
      const report = CheckReport(
        detectedPlatform: HostPlatform.generic,
        findings: <CheckFinding>[
          CheckFinding(
            ruleId: FindingId.indexCacheHeader,
            severity: Severity.fail,
            path: 'index.html',
            message: 'Risky headers (immutable)',
          ),
          CheckFinding(
            ruleId: FindingId.hashedAssetCacheHeader,
            severity: Severity.warn,
            path: 'main.dart.5f77f974.wasm',
            message: 'Missing immutable',
          ),
        ],
      );
      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: true,
      );
      expect(result.posture, CachingPosture.broken);
      expect(
        result.findings,
        contains(isAuditFinding(id: .indexCacheHeader, severity: .fail)),
      );
      expect(
        result.findings,
        contains(isAuditFinding(id: .hashedAssetCacheHeader, severity: .info)),
      );
    });

    test(
      'suppresses CH-OK when strictContentHash fails CH-01 on unhashed build',
      () async {
        final report = await _analyzeSite(
          hashed: false,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'max-age=0, must-revalidate',
          notFoundCacheControl: 'no-cache',
        );
        final strict = const CachingHeaderGrader(strictContentHash: true)
            .grade(checkReport: report, usesContentHash: false);
        expect(strict.posture, CachingPosture.broken);
        expect(
          strict.findings,
          contains(isAuditFinding(id: .unhashedContent, severity: .fail)),
        );
        expect(
          strict.findings,
          isNot(contains(isAuditFinding(id: .cachingOk))),
        );
      },
    );

    test('keeps heterogeneous TTLs, HTTP status codes, and .wasm F-05 '
        'diagnostics separate when grouping', () async {
      final heteroReport = CheckReport(
        detectedPlatform: HostPlatform.generic,
        findings: const <CheckFinding>[
          CheckFinding(
            ruleId: FindingId.hashedAssetCacheHeader,
            severity: Severity.fail,
            path: 'main.dart.785ea741.js',
            message: 'Short TTL',
          ),
          CheckFinding(
            ruleId: FindingId.hashedAssetCacheHeader,
            severity: Severity.fail,
            path: 'main.dart.5f77f974.wasm',
            message: 'Very short TTL',
          ),
          CheckFinding(
            ruleId: FindingId.hashedManifestCacheHeader,
            severity: Severity.fail,
            path: 'assets/AssetManifest.bin.10579154.json',
            message: 'Returned HTTP 404.',
          ),
          CheckFinding(
            ruleId: FindingId.hashedManifestCacheHeader,
            severity: Severity.fail,
            path: 'assets/FontManifest.e5f60718.json',
            message: 'Returned HTTP 503.',
          ),
        ],
        artifacts: UrlCheckArtifacts(
          baseUri: Uri.parse('https://example.test/'),
          assetResponses: <String, http.Response>{
            'main.dart.785ea741.js': http.Response(
              '',
              200,
              headers: const <String, String>{'cache-control': 'max-age=300'},
            ),
            'main.dart.5f77f974.wasm': http.Response(
              '',
              200,
              headers: const <String, String>{'cache-control': 'max-age=30'},
            ),
            'assets/AssetManifest.bin.10579154.json': http.Response('', 404),
            'assets/FontManifest.e5f60718.json': http.Response('', 503),
          },
          hasHashedAssets: true,
        ),
      );
      final res = const CachingHeaderGrader().grade(
        checkReport: heteroReport,
        usesContentHash: true,
      );
      final f03 = res.findings
          .where((AuditFinding f) => f.id == .hashedAssetCacheHeader)
          .toList();
      expect(
        f03,
        unorderedEquals(<Matcher>[
          isAuditFinding(
            detail: allOf(contains('max-age=300'), contains('(300s)')),
          ),
          isAuditFinding(
            detail: allOf(contains('max-age=30'), contains('(30s)')),
          ),
        ]),
      );

      final f04 = res.findings
          .where((AuditFinding f) => f.id == .hashedManifestCacheHeader)
          .toList();
      expect(
        f04,
        unorderedEquals(<Matcher>[
          isAuditFinding(detail: contains('404')),
          isAuditFinding(detail: contains('503')),
        ]),
      );

      final spaReport = await _analyzeSite(
        hashed: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        spaFallbackOnMissing: true,
      );
      final spaRes = const CachingHeaderGrader().grade(
        checkReport: spaReport,
        usesContentHash: true,
      );
      expect(
        spaRes.findings,
        contains(
          isAuditFinding(
            id: .spaRewritePoisoning,
            detail: contains('WebAssembly.compileStreaming()'),
          ),
        ),
      );
    });

    test(
      'handles RFC 9111 no-cache/no-store + max-age, ambiguous CDN headers, '
      'and 404 max-age + s-maxage=0 without false escalation or masking',
      () async {
        final noStoreWithMaxAge = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'no-cache, no-store, max-age=86400',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        final res1 = const CachingHeaderGrader().grade(
          checkReport: noStoreWithMaxAge,
          usesContentHash: true,
        );
        expect(res1.posture, CachingPosture.suboptimal);
        final f01 = res1.findings.singleWhere(
          (AuditFinding f) => f.id == .indexCacheHeader,
        );
        expect(
          f01,
          isAuditFinding(
            severity: .warn,
            title: contains('Ambiguous Cache-Control'),
          ),
        );

        final cdnPublic = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'no-store',
          rootExtraHeaders: const <String, String>{
            'cdn-cache-control': 'public',
          },
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        final res2 = const CachingHeaderGrader().grade(
          checkReport: cdnPublic,
          usesContentHash: true,
        );
        expect(res2.posture, CachingPosture.suboptimal);
        final f01Cdn = res2.findings.singleWhere(
          (AuditFinding f) => f.id == .indexCacheHeader,
        );
        expect(
          f01Cdn,
          isAuditFinding(
            title: allOf(
              contains('Ambiguous Cache-Control'),
              isNot(contains('Missing Cache-Control')),
            ),
          ),
        );

        final masked404 = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'max-age=3600, s-maxage=0',
        );
        final res3 = const CachingHeaderGrader().grade(
          checkReport: masked404,
          usesContentHash: true,
        );
        expect(res3.posture, CachingPosture.broken);
        expect(
          res3.findings,
          contains(isAuditFinding(id: .negativeCache404, severity: .fail)),
        );
      },
    );

    test(
      'uses accurate copy for partial-hashed skew and hashed short-404s, and '
      'enforces strictContentHash across hashed/F-12/F-06 tiers',
      () async {
        final partial = CheckReport(
          detectedPlatform: HostPlatform.generic,
          findings: const <CheckFinding>[
            CheckFinding(
              ruleId: FindingId.hashedAssetCacheHeader,
              severity: Severity.fail,
              path: 'main.dart.js',
              message: 'Unhashed cached',
            ),
          ],
          artifacts: UrlCheckArtifacts(
            baseUri: Uri.parse('https://example.test/'),
            assetResponses: <String, http.Response>{
              'main.dart.js': http.Response(
                '',
                200,
                headers: const <String, String>{'cache-control': 'max-age=300'},
              ),
            },
            hasHashedAssets: true,
          ),
        );
        final partialRes = const CachingHeaderGrader().grade(
          checkReport: partial,
          usesContentHash: true,
        );
        expect(
          partialRes.findings
              .singleWhere(
                (AuditFinding f) => f.id == FindingId.hashedAssetCacheHeader,
              )
              .detail,
          contains('version-skew window'),
        );

        final hashedShort404 = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'max-age=30',
        );
        final short404Res = const CachingHeaderGrader().grade(
          checkReport: hashedShort404,
          usesContentHash: true,
        );
        final f06Short = short404Res.findings.singleWhere(
          (AuditFinding f) => f.id == FindingId.negativeCache404,
        );
        expect(
          f06Short.detail,
          isNot(contains('before enabling --web-content-hash')),
        );

        final missingImmutable = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=31536000',
          notFoundCacheControl: 'no-cache',
        );
        final strictMissingImm = const CachingHeaderGrader(
          strictContentHash: true,
        ).grade(checkReport: missingImmutable, usesContentHash: true);
        expect(strictMissingImm.posture, CachingPosture.suboptimal);
        expect(
          strictMissingImm.findings
              .singleWhere(
                (AuditFinding f) => f.id == FindingId.hashedAssetCacheHeader,
              )
              .severity,
          FindingSeverity.warn,
        );

        final oneDayHashed = await _analyzeSite(
          hashed: true,
          rootCacheControl: 'max-age=0, must-revalidate',
          hashedCacheControl: 'public, max-age=86400',
          notFoundCacheControl: 'no-cache',
        );
        final strictOneDay = const CachingHeaderGrader(strictContentHash: true)
            .grade(checkReport: oneDayHashed, usesContentHash: true);
        expect(strictOneDay.posture, CachingPosture.broken);
        expect(
          strictOneDay.findings
              .singleWhere(
                (AuditFinding f) => f.id == FindingId.hashedAssetCacheHeader,
              )
              .severity,
          FindingSeverity.fail,
        );

        final fbNoCache = await _analyzeSite(
          hashed: true,
          extraHeaders: const <String, String>{
            'vary': 'x-fh-requested-host, accept-encoding',
          },
          rootCacheControl: 'no-cache',
          hashedCacheControl: 'public, max-age=31536000, immutable',
          notFoundCacheControl: 'no-cache',
        );
        final strictF12 = const CachingHeaderGrader(strictContentHash: true)
            .grade(checkReport: fbNoCache, usesContentHash: true);
        expect(strictF12.posture, CachingPosture.suboptimal);
        expect(
          strictF12.findings
              .singleWhere(
                (AuditFinding f) => f.id == FindingId.firebaseFastlyCachePass,
              )
              .severity,
          FindingSeverity.warn,
        );
      },
    );

    test('renders caching_posture in AuditReport JSON and Markdown', () {
      const staticReport = StaticAuditReport(
        url: 'https://example.test/',
        finalUrl: 'https://example.test/',
        wrapperKind: 'standalone',
        needsTier1WrapperResolution: false,
        headers: SecurityHeadersSummary(
          detectedPlatform: 'githubPages',
          crossOriginIsolated: false,
        ),
        cachingPosture: CachingPosture.optimizable,
        findings: <AuditFinding>[],
      );
      const probeReport = ProbeReport(
        url: 'https://example.test/',
        finalUrl: 'https://example.test/',
        flutterReady: true,
        viewportWidth: 1440,
        viewportHeight: 900,
        runtime: RuntimeFingerprint(
          hasFlutterView: true,
          hasCanvas: true,
          hasFlutterGlobal: true,
          hasFlutterConfiguration: false,
          renderer: 'skwasm',
          compileTarget: 'dart2wasm',
          hasCanvasKit: false,
          crossOriginIsolated: false,
          isSoftwareRenderer: true,
        ),
        coldBoot: ColdBootMetrics(requestCount: 1, wireBytes: 100),
        a11y: A11yProbeSummary(),
        findings: <AuditFinding>[],
      );
      const auditReport = AuditReport(
        url: 'https://example.test/',
        staticReport: staticReport,
        probeReport: probeReport,
      );
      final json = auditReport.toJson();
      final staticJson = json['static_audit']! as Map<String, Object?>;
      expect(staticJson, containsPair('caching_posture', 'optimizable'));
      expect(
        ReportFormatter.formatAuditMarkdown(auditReport),
        contains('- **Caching Posture**: `optimizable`'),
      );
    });

    test('strips query strings before hash classification and Wasm SPA '
        'fallback grouping', () {
      const jsPath = 'main.foss.dart.js?v=1.20261205.0';
      const wasmPath = 'main.dart.wasm?v=1';
      final report = CheckReport(
        detectedPlatform: .generic,
        findings: const <CheckFinding>[
          CheckFinding(
            ruleId: .hashedAssetCacheHeader,
            severity: .fail,
            path: jsPath,
            message: 'Unhashed mainJsPath cached with max-age=14400.',
          ),
          CheckFinding(
            ruleId: .spaRewritePoisoning,
            severity: .fail,
            path: wasmPath,
            message: 'SPA catch-all rewrite poisoning on wasm.',
          ),
          CheckFinding(
            ruleId: .spaRewritePoisoning,
            severity: .fail,
            path: jsPath,
            message: 'SPA catch-all rewrite poisoning on js.',
          ),
        ],
        artifacts: UrlCheckArtifacts(
          baseUri: Uri.parse('https://example.test/'),
          assetResponses: <String, http.Response>{
            jsPath: http.Response(
              'console.log(1);',
              200,
              headers: const <String, String>{'cache-control': 'max-age=14400'},
            ),
            wasmPath: http.Response(
              '<!DOCTYPE html>',
              200,
              headers: const <String, String>{
                'cache-control': 'max-age=14400',
                'content-type': 'text/html',
              },
            ),
          },
        ),
      );

      final result = const CachingHeaderGrader().grade(
        checkReport: report,
        usesContentHash: false,
      );
      expect(result.posture, CachingPosture.broken);
      expect(
        result.findings,
        contains(
          isAuditFinding(
            id: .hashedAssetCacheHeader,
            severity: .fail,
            title: contains('Cache poisoning risk on mutable resource'),
          ),
        ),
      );
      final spaFindings = result.findings
          .where((AuditFinding f) => f.id == .spaRewritePoisoning)
          .toList();
      expect(spaFindings, hasLength(2));
      expect(
        spaFindings,
        containsAll(<Matcher>[
          isAuditFinding(title: contains(wasmPath)),
          isAuditFinding(title: contains(jsPath)),
        ]),
      );
    });

    test('grades Design B flutter_build/<hash>/ assets as hashed (optimal when '
        'immutable, optimizable when max-age=3600)', () async {
      final optimalReport = await _analyzeSite(
        hashed: true,
        designB: true,
        includePrecacheManifest: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=31536000, immutable',
        notFoundCacheControl: 'no-cache',
      );
      final optimalGrade = const CachingHeaderGrader().grade(
        checkReport: optimalReport,
        usesContentHash: true,
      );
      expect(optimalGrade.posture, CachingPosture.optimal);
      expect(
        optimalGrade.findings,
        contains(isAuditFinding(id: .cachingOk, severity: .ok)),
      );

      final shortTtlReport = await _analyzeSite(
        hashed: true,
        designB: true,
        rootCacheControl: 'max-age=0, must-revalidate',
        hashedCacheControl: 'public, max-age=3600',
        notFoundCacheControl: 'no-cache',
      );
      final shortTtlGrade = const CachingHeaderGrader().grade(
        checkReport: shortTtlReport,
        usesContentHash: true,
      );
      expect(shortTtlGrade.posture, CachingPosture.optimizable);
      expect(
        shortTtlGrade.findings,
        contains(
          isAuditFinding(
            id: .hashedAssetCacheHeader,
            severity: .info,
            title: contains('Optimizable hashed asset Cache-Control'),
          ),
        ),
      );
    });
  });
}

final class const _MockSiteSpec({
  required final String wasmPath,
  required final String mjsPath,
  required final String jsPath,
  required final String assetManifest,
  required final String fontManifest,
  required final String bootstrapBody,
  required final String precacheBody,
  required final String rootCacheControl,
  required final String hashedCacheControl,
  required final String? notFoundCacheControl,
  required final bool includePrecacheManifest,
  required final bool includeEtag,
  required final bool includeVary,
  required final bool spaFallbackOnMissing,
  required final Map<String, String> extraHeaders,
  required final Map<String, String> rootExtraHeaders,
});

http.Response _handleMockSiteRequest(_MockSiteSpec spec, http.Request req) {
  final path = req.url.path;
  final common = <String, String>{...spec.extraHeaders};
  if (path == '/' || path == '/index.html') {
    return _mockRootResponse(spec, req, common);
  }
  if (path == '/flutter_bootstrap.js') {
    return http.Response(
      spec.bootstrapBody,
      200,
      headers: <String, String>{
        ...common,
        ...spec.rootExtraHeaders,
        'content-type': 'text/javascript',
        if (spec.rootCacheControl.isNotEmpty)
          'cache-control': spec.rootCacheControl,
      },
    );
  }
  if (path == '/${spec.wasmPath}' ||
      path == '/${spec.mjsPath}' ||
      path == '/${spec.jsPath}') {
    final isWasm = path.endsWith('.wasm');
    return http.Response(
      'x' * 2048,
      200,
      headers: <String, String>{
        ...common,
        'content-type': isWasm ? 'application/wasm' : 'text/javascript',
        if (spec.hashedCacheControl.isNotEmpty)
          'cache-control': spec.hashedCacheControl,
        'content-encoding': 'gzip',
        if (spec.includeVary) 'vary': '${common['vary'] ?? ''} accept-encoding',
      },
    );
  }
  return _mockSecondaryResponse(spec, path, common);
}

http.Response _mockRootResponse(
  _MockSiteSpec spec,
  http.Request req,
  Map<String, String> common,
) {
  if (spec.includeEtag && req.headers['If-None-Match'] == '"v1"') {
    return http.Response('', 304, headers: common);
  }
  return http.Response(
    '<!DOCTYPE html><html><body></body></html>',
    200,
    headers: <String, String>{
      ...common,
      ...spec.rootExtraHeaders,
      'content-type': 'text/html; charset=utf-8',
      if (spec.rootCacheControl.isNotEmpty)
        'cache-control': spec.rootCacheControl,
      if (spec.includeEtag) 'etag': '"v1"',
    },
  );
}

http.Response _mockSecondaryResponse(
  _MockSiteSpec spec,
  String path,
  Map<String, String> common,
) {
  if (path == '/assets/${spec.assetManifest}' ||
      path == '/assets/${spec.fontManifest}') {
    return http.Response(
      '{}',
      200,
      headers: <String, String>{
        ...common,
        'content-type': 'application/json',
        if (spec.hashedCacheControl.isNotEmpty)
          'cache-control': spec.hashedCacheControl,
      },
    );
  }
  if (spec.includePrecacheManifest && path == '/precache_manifest.json') {
    return http.Response(
      spec.precacheBody,
      200,
      headers: <String, String>{
        ...common,
        'content-type': 'application/json',
        if (spec.rootCacheControl.isNotEmpty)
          'cache-control': spec.rootCacheControl,
      },
    );
  }
  if (spec.spaFallbackOnMissing) {
    return http.Response(
      '<!DOCTYPE html><html></html>',
      200,
      headers: <String, String>{
        ...common,
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'max-age=0, must-revalidate',
      },
    );
  }
  final notFoundCc = spec.notFoundCacheControl;
  return http.Response(
    'Not Found',
    404,
    headers: <String, String>{
      ...common,
      if (notFoundCc != null && notFoundCc.isNotEmpty)
        'cache-control': notFoundCc,
    },
  );
}

Future<CheckReport> _analyzeSite({
  required bool hashed,
  bool designB = false,
  required String rootCacheControl,
  required String hashedCacheControl,
  String? notFoundCacheControl,
  bool includeWasm = true,
  bool requireWasm = true,
  bool includePrecacheManifest = false,
  bool includeEtag = true,
  bool includeVary = true,
  bool spaFallbackOnMissing = false,
  Map<String, String> extraHeaders = const <String, String>{},
  Map<String, String> rootExtraHeaders = const <String, String>{},
}) {
  final wasmPath = !hashed
      ? 'main.dart.wasm'
      : designB
      ? 'flutter_build/5f77f974/main.dart.wasm'
      : 'main.dart.5f77f974.wasm';
  final mjsPath = !hashed
      ? 'main.dart.mjs'
      : designB
      ? 'flutter_build/5f77f974/main.dart.mjs'
      : 'main.dart.db41cfdb.mjs';
  final jsPath = !hashed
      ? 'main.dart.js'
      : designB
      ? 'flutter_build/785ea741/main.dart.js'
      : 'main.dart.785ea741.js';
  final assetManifest = hashed
      ? 'AssetManifest.bin.10579154.json'
      : 'AssetManifest.bin.json';
  final fontManifest = hashed
      ? 'FontManifest.e5f60718.json'
      : 'FontManifest.json';

  final builds = <Map<String, String>>[
    if (includeWasm)
      <String, String>{
        'compileTarget': 'dart2wasm',
        'renderer': 'skwasm',
        'mainWasmPath': wasmPath,
        'jsSupportRuntimePath': mjsPath,
      },
    <String, String>{
      'compileTarget': 'dart2js',
      'renderer': 'canvaskit',
      'mainJsPath': jsPath,
    },
  ];
  final bootstrapConfig = jsonEncode(<String, Object?>{
    'engineRevision': 'abc123',
    'builds': builds,
    if (hashed) 'assetManifest': assetManifest,
    if (hashed) 'fontManifest': fontManifest,
  });
  final precacheBody = jsonEncode(<String, Object?>{
    'version': 1,
    'entries': <Map<String, Object?>>[
      if (includeWasm)
        <String, Object?>{
          'url': wasmPath,
          'hash': '5f77f974',
          'urlHashed': true,
        },
      if (includeWasm)
        <String, Object?>{
          'url': mjsPath,
          'hash': 'db41cfdb',
          'urlHashed': true,
        },
      <String, Object?>{'url': jsPath, 'hash': '785ea741', 'urlHashed': true},
    ],
  });

  final spec = _MockSiteSpec(
    wasmPath: wasmPath,
    mjsPath: mjsPath,
    jsPath: jsPath,
    assetManifest: assetManifest,
    fontManifest: fontManifest,
    bootstrapBody: '_flutter.buildConfig = $bootstrapConfig;',
    precacheBody: precacheBody,
    rootCacheControl: rootCacheControl,
    hashedCacheControl: hashedCacheControl,
    notFoundCacheControl: notFoundCacheControl,
    includePrecacheManifest: includePrecacheManifest,
    includeEtag: includeEtag,
    includeVary: includeVary,
    spaFallbackOnMissing: spaFallbackOnMissing,
    extraHeaders: extraHeaders,
    rootExtraHeaders: rootExtraHeaders,
  );

  return UrlChecker(
    'https://example.test/',
    client: MockClient(
      (http.Request req) async => _handleMockSiteRequest(spec, req),
    ),
    requireWasm: requireWasm,
  ).analyze();
}
