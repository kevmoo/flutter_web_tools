import 'dart:math' as math;

import 'package:http/http.dart' as http;

import 'findings.dart';
import 'url_checker.dart';

/// Graded Tier 0 caching findings and summary [CachingPosture].
final class const CachingGradeResult({
  required final CachingPosture posture,
  required final List<AuditFinding> findings,
});

enum _CacheReason {
  httpError,
  mutableShortTtl,
  mutableSuboptimalTtl,
  mutableMissingHeader,
  mutableAmbiguousHeader,
  mutablePoison,
  hashedMissingImmutable,
  hashedOptimizableTtl,
  hashedUncached,
  hashedShortTtl,
  negative404Suboptimal,
  negative404Broken,
  firebaseEdgePass,
  generic,
}

final class const _GradedFinding({
  required final CheckFinding finding,
  required final FindingSeverity severity,
  required final _CacheReason reason,
  required final String headerSummary,
  final String? rawCacheControl,
  final int? effectiveTtlSeconds,
  final int? statusCode,
  final bool isHostLocked = false,
}) {
  bool get _isWasmPath =>
      stripQueryAndFragment(finding.path).toLowerCase().endsWith('.wasm');

  String get _groupVariant => switch (reason) {
    .httpError => 'http:${statusCode ?? finding.message}',
    .generic when finding.ruleId == .spaRewritePoisoning =>
      '${_isWasmPath ? 'wasm' : 'other'}:$headerSummary',
    .generic => finding.message,
    _ => headerSummary,
  };

  (FindingId, FindingSeverity, _CacheReason, String) get groupKey =>
      (finding.ruleId, severity, reason, _groupVariant);
}

/// Translates [UrlChecker] results onto the four-level HTTP caching health
/// scale (`optimal`, `optimizable`, `suboptimal`, `broken`).
final class const CachingHeaderGrader({final bool strictContentHash = false}) {
  static const int shortEntrypointMaxAgeSeconds = 600;
  static const int boundedMutableMaxAgeSeconds = 3600;
  static const int minOptimizableHashedMaxAgeSeconds = 600;
  static const int targetImmutableHashedMaxAgeSeconds = 31_536_000;
  static const int maxShort404MaxAgeSeconds = 60;

  static const Set<FindingId> _hostLockedCacheRules = <FindingId>{
    .indexCacheHeader,
    .bootstrapCacheHeader,
    .hashedAssetCacheHeader,
    .hashedManifestCacheHeader,
    .mutableAssetCacheHeader,
  };
  static const Set<FindingId> _alwaysBrokenRules = <FindingId>{
    .spaRewritePoisoning,
    .precacheManifestIntegrity,
    .wasmMimeType,
    .javascriptMimeType,
  };

  /// Grades [checkReport] findings onto the 4-level caching posture scale,
  /// reconciling Brotli-only [compressedPaths] and collapsing host-locked
  /// GitHub Pages TTL findings into a single `CH-HOST-01` platform finding.
  CachingGradeResult grade({
    required CheckReport checkReport,
    required bool usesContentHash,
    Set<String> compressedPaths = const <String>{},
  }) {
    final findings = <AuditFinding>[];
    if (!usesContentHash) {
      findings.add(
        _buildUnhashedAdvisory(detectedPlatform: checkReport.detectedPlatform),
      );
    }

    final collected = _collectCheckFindings(
      checkReport: checkReport,
      usesContentHash: usesContentHash,
      compressedPaths: compressedPaths,
      findings: findings,
    );
    _appendCollectedFindings(
      collected,
      detectedPlatform: checkReport.detectedPlatform,
      usesContentHash: usesContentHash,
      findings: findings,
    );

    return CachingGradeResult(
      posture: _computePosture(findings),
      findings: findings,
    );
  }

  ({
    List<_GradedFinding> hostLocked,
    Map<
      (FindingId, FindingSeverity, _CacheReason, String),
      List<_GradedFinding>
    >
    grouped,
    int okCount,
    bool hasNonOkProbeFinding,
  })
  _collectCheckFindings({
    required CheckReport checkReport,
    required bool usesContentHash,
    required Set<String> compressedPaths,
    required List<AuditFinding> findings,
  }) {
    final hostLocked = <_GradedFinding>[];
    final grouped =
        <
          (FindingId, FindingSeverity, _CacheReason, String),
          List<_GradedFinding>
        >{};
    var okCount = 0;
    var hasNonOkProbeFinding = false;

    for (final f in checkReport.findings) {
      if (f.severity == .ok) {
        okCount++;
        if (f.ruleId == .wasmBuildTarget) {
          findings.add(_buildWasmTargetFinding(f, .ok));
        }
        continue;
      }
      if (f.ruleId == .payloadCompression && compressedPaths.contains(f.path)) {
        continue;
      }
      if (f.ruleId == .wasmBuildTarget) {
        findings.add(_buildWasmTargetFinding(f, .warn));
        continue;
      }
      hasNonOkProbeFinding = true;
      final graded = _gradeFinding(
        f,
        resp: _lookupResponse(checkReport.artifacts, f.path),
        detectedPlatform: checkReport.detectedPlatform,
        usesContentHash: usesContentHash,
      );
      _recordGradedFinding(graded, hostLocked: hostLocked, grouped: grouped);
    }

    return (
      hostLocked: hostLocked,
      grouped: grouped,
      okCount: okCount,
      hasNonOkProbeFinding: hasNonOkProbeFinding,
    );
  }

  static void _recordGradedFinding(
    _GradedFinding graded, {
    required List<_GradedFinding> hostLocked,
    required Map<
      (FindingId, FindingSeverity, _CacheReason, String),
      List<_GradedFinding>
    >
    grouped,
  }) {
    if (graded.isHostLocked) {
      hostLocked.add(graded);
      return;
    }
    grouped.putIfAbsent(graded.groupKey, () => <_GradedFinding>[]).add(graded);
  }

  void _appendCollectedFindings(
    ({
      List<_GradedFinding> hostLocked,
      Map<
        (FindingId, FindingSeverity, _CacheReason, String),
        List<_GradedFinding>
      >
      grouped,
      int okCount,
      bool hasNonOkProbeFinding,
    })
    collected, {
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
    required List<AuditFinding> findings,
  }) {
    if (collected.hostLocked.isNotEmpty) {
      findings.add(
        _buildGitHubPagesHostFinding(
          collected.hostLocked,
          usesContentHash: usesContentHash,
        ),
      );
    }
    for (final group in collected.grouped.values) {
      findings.add(
        _buildGroupedFinding(
          group,
          detectedPlatform: detectedPlatform,
          usesContentHash: usesContentHash,
        ),
      );
    }
    final hasStrictUnhashedFail = strictContentHash && !usesContentHash;
    if (collected.okCount > 0 &&
        !collected.hasNonOkProbeFinding &&
        !hasStrictUnhashedFail) {
      findings.add(
        AuditFinding(
          id: .cachingOk,
          severity: .ok,
          owner: .app,
          title: 'HTTP caching checks passed',
          detail:
              '${collected.okCount} caching/MIME/compression probes passed.',
        ),
      );
    }
  }

  AuditFinding _buildUnhashedAdvisory({
    required HostPlatform detectedPlatform,
  }) {
    final isGitHubPages = detectedPlatform == .githubPages;
    return AuditFinding(
      id: .unhashedContent,
      severity: strictContentHash ? .fail : .info,
      owner: .app,
      title: 'Build does not use --web-content-hash',
      detail:
          'Entrypoints use unhashed filenames without precache_manifest.json.',
      remediation: isGitHubPages
          ? 'Build with "flutter build web --wasm --web-content-hash" to '
                'prevent cross-file version skew during GitHub Pages\' '
                '10-minute cache window (migrate hosting for 1-year immutable '
                'caching).'
          : 'Build with "flutter build web --wasm --web-content-hash" for '
                'immutable 1-year asset caching.',
    );
  }

  static AuditFinding _buildWasmTargetFinding(
    CheckFinding finding,
    FindingSeverity severity,
  ) => AuditFinding(
    id: finding.ruleId,
    severity: severity,
    owner: .app,
    title: switch (severity) {
      .ok when finding.message.contains('JS-only') =>
        'JS-only build target allowed (--no-wasm)',
      .ok => 'WebAssembly (dart2wasm) build target detected',
      _ => 'WebAssembly (dart2wasm) build target not detected',
    },
    detail: finding.message,
  );

  static http.Response? _lookupResponse(
    UrlCheckArtifacts? artifacts,
    String path,
  ) {
    if (artifacts == null) return null;
    return switch (path) {
      'index.html' || '/' => artifacts.indexResponse,
      'flutter_bootstrap.js' => artifacts.bootstrapResponse,
      _ =>
        artifacts.assetResponses[path] ?? artifacts.missingProbeResponses[path],
    };
  }

  _GradedFinding _gradeFinding(
    CheckFinding finding, {
    required http.Response? resp,
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
  }) {
    final summary = _formatHeaderSummary(resp);
    final rawCc = resp == null ? null : _header(resp, 'cache-control')?.trim();
    if (_isHttpError(finding, resp)) {
      return _GradedFinding(
        finding: finding,
        severity: .fail,
        reason: .httpError,
        headerSummary: summary,
        rawCacheControl: rawCc,
        statusCode: resp?.statusCode,
      );
    }
    if (_alwaysBrokenRules.contains(finding.ruleId)) {
      return _GradedFinding(
        finding: finding,
        severity: .fail,
        reason: .generic,
        headerSummary: summary,
        rawCacheControl: rawCc,
      );
    }
    if (finding.ruleId == .firebaseFastlyCachePass) {
      return _GradedFinding(
        finding: finding,
        severity: strictContentHash ? .warn : .info,
        reason: .firebaseEdgePass,
        headerSummary: summary,
        rawCacheControl: rawCc,
      );
    }
    if (finding.ruleId == .negativeCache404) {
      return _gradeNegative404(
        finding,
        resp: resp,
        usesContentHash: usesContentHash,
        headerSummary: summary,
        rawCc: rawCc,
      );
    }
    if (_isHashedCacheRule(finding)) {
      return _gradeHashedAsset(
        finding,
        resp: resp,
        detectedPlatform: detectedPlatform,
        headerSummary: summary,
        rawCc: rawCc,
      );
    }
    if (_hostLockedCacheRules.contains(finding.ruleId)) {
      return _gradeMutableResource(
        finding,
        resp: resp,
        detectedPlatform: detectedPlatform,
        usesContentHash: usesContentHash,
        headerSummary: summary,
        rawCc: rawCc,
      );
    }
    return _GradedFinding(
      finding: finding,
      severity: finding.severity == .fail ? .fail : .warn,
      reason: .generic,
      headerSummary: summary,
      rawCacheControl: rawCc,
    );
  }

  _GradedFinding _gradeMutableResource(
    CheckFinding finding, {
    required http.Response? resp,
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
    required String headerSummary,
    required String? rawCc,
  }) {
    if (resp == null) {
      return _gradeMutableWithoutResponse(
        finding,
        detectedPlatform: detectedPlatform,
        usesContentHash: usesContentHash,
        headerSummary: headerSummary,
      );
    }
    final cc = CacheDirectives.parse(rawCc);
    final cdnCc = _parseCdnDirectives(resp);
    final worstTtl = _worstMutableTtl(cc, cdnCc);

    if (_isMutablePoison(cc, cdnCc, worstTtl)) {
      return _GradedFinding(
        finding: finding,
        severity: .fail,
        reason: .mutablePoison,
        headerSummary: headerSummary,
        rawCacheControl: rawCc,
        effectiveTtlSeconds: worstTtl,
      );
    }
    if (worstTtl == null || worstTtl <= 0) {
      final isMissing = rawCc == null || rawCc.isEmpty;
      return _GradedFinding(
        finding: finding,
        severity: _strictFailOrWarn(),
        reason: isMissing ? .mutableMissingHeader : .mutableAmbiguousHeader,
        headerSummary: headerSummary,
        rawCacheControl: rawCc,
      );
    }
    final isHostLocked = _isGitHubPagesHostLockedTtl(
      detectedPlatform,
      worstTtl,
    );
    final isSafeHashedEntrypoint =
        usesContentHash &&
        _isHashedBuildEntrypoint(finding) &&
        worstTtl <= shortEntrypointMaxAgeSeconds;
    return _GradedFinding(
      finding: finding,
      severity: _resolveMutableTtlSeverity(isSafeHashedEntrypoint),
      reason: isSafeHashedEntrypoint ? .mutableShortTtl : .mutableSuboptimalTtl,
      headerSummary: headerSummary,
      rawCacheControl: rawCc,
      effectiveTtlSeconds: worstTtl,
      isHostLocked: isHostLocked,
    );
  }

  static CacheDirectives? _parseCdnDirectives(http.Response resp) {
    final rawCdn =
        _header(resp, 'cdn-cache-control') ??
        _header(resp, 'surrogate-control');
    return rawCdn == null ? null : CacheDirectives.parse(rawCdn);
  }

  static bool _isMutablePoison(
    CacheDirectives cc,
    CacheDirectives? cdnCc,
    int? worstTtl,
  ) =>
      cc.immutable ||
      (cdnCc?.immutable ?? false) ||
      (worstTtl != null && worstTtl > boundedMutableMaxAgeSeconds);

  static bool _isGitHubPagesHostLockedTtl(
    HostPlatform detectedPlatform,
    int ttl,
  ) => detectedPlatform == .githubPages && ttl <= shortEntrypointMaxAgeSeconds;

  FindingSeverity _strictFailOrWarn() => strictContentHash ? .fail : .warn;

  FindingSeverity _resolveMutableTtlSeverity(bool isSafeHashedEntrypoint) {
    if (strictContentHash) return .fail;
    return isSafeHashedEntrypoint ? .info : .warn;
  }

  _GradedFinding _gradeMutableWithoutResponse(
    CheckFinding finding, {
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
    required String headerSummary,
  }) {
    if (finding.message.toLowerCase().contains('immutable')) {
      return _GradedFinding(
        finding: finding,
        severity: .fail,
        reason: .mutablePoison,
        headerSummary: headerSummary,
      );
    }
    final isHostLocked = detectedPlatform == .githubPages;
    final isSafeHashedEntrypoint =
        isHostLocked && usesContentHash && _isHashedBuildEntrypoint(finding);
    return _GradedFinding(
      finding: finding,
      severity: _resolveMutableTtlSeverity(isSafeHashedEntrypoint),
      reason: isSafeHashedEntrypoint ? .mutableShortTtl : .mutableSuboptimalTtl,
      headerSummary: headerSummary,
      isHostLocked: isHostLocked,
    );
  }

  _GradedFinding _gradeHashedAsset(
    CheckFinding finding, {
    required http.Response? resp,
    required HostPlatform detectedPlatform,
    required String headerSummary,
    required String? rawCc,
  }) {
    if (resp == null) {
      return _gradeHashedWithoutResponse(
        finding,
        detectedPlatform: detectedPlatform,
        headerSummary: headerSummary,
      );
    }
    final cc = CacheDirectives.parse(rawCc);
    final effectiveTtl = _effectiveHashedTtl(cc);
    if (_isHashedDisabledOrPrivate(rawCc, cc, effectiveTtl)) {
      return _GradedFinding(
        finding: finding,
        severity: _strictFailOrWarn(),
        reason: .hashedUncached,
        headerSummary: headerSummary,
        rawCacheControl: rawCc,
        effectiveTtlSeconds: effectiveTtl,
      );
    }
    if (effectiveTtl! < minOptimizableHashedMaxAgeSeconds) {
      return _GradedFinding(
        finding: finding,
        severity: _strictFailOrWarn(),
        reason: .hashedShortTtl,
        headerSummary: headerSummary,
        rawCacheControl: rawCc,
        effectiveTtlSeconds: effectiveTtl,
      );
    }
    final missingImmutableOnly =
        effectiveTtl >= targetImmutableHashedMaxAgeSeconds && !cc.immutable;
    return _GradedFinding(
      finding: finding,
      severity: _resolveHashedOptimizableSeverity(missingImmutableOnly),
      reason: missingImmutableOnly
          ? .hashedMissingImmutable
          : .hashedOptimizableTtl,
      headerSummary: headerSummary,
      rawCacheControl: rawCc,
      effectiveTtlSeconds: effectiveTtl,
      isHostLocked: _isGitHubPagesHostLockedTtl(detectedPlatform, effectiveTtl),
    );
  }

  _GradedFinding _gradeHashedWithoutResponse(
    CheckFinding finding, {
    required HostPlatform detectedPlatform,
    required String headerSummary,
  }) {
    final isMissingImmutable = finding.severity == .warn;
    final severity = isMissingImmutable
        ? _resolveHashedOptimizableSeverity(true)
        : _strictFailOrWarn();
    return _GradedFinding(
      finding: finding,
      severity: severity,
      reason: isMissingImmutable ? .hashedMissingImmutable : .hashedUncached,
      headerSummary: headerSummary,
      isHostLocked: detectedPlatform == .githubPages,
    );
  }

  static bool _isHashedDisabledOrPrivate(
    String? rawCc,
    CacheDirectives cc,
    int? effectiveTtl,
  ) =>
      rawCc == null ||
      rawCc.isEmpty ||
      cc.noCache ||
      cc.noStore ||
      cc.privateDirective ||
      effectiveTtl == null ||
      effectiveTtl <= 0;

  FindingSeverity _resolveHashedOptimizableSeverity(bool missingImmutableOnly) {
    if (!strictContentHash) return .info;
    return missingImmutableOnly ? .warn : .fail;
  }

  _GradedFinding _gradeNegative404(
    CheckFinding finding, {
    required http.Response? resp,
    required bool usesContentHash,
    required String headerSummary,
    required String? rawCc,
  }) {
    if (resp == null) {
      return _gradeNegative404WithoutResponse(
        finding,
        usesContentHash: usesContentHash,
        headerSummary: headerSummary,
      );
    }
    final cc = CacheDirectives.parse(rawCc);
    final effectiveTtl = _maxNegativeCacheTtl(cc, _parseCdnDirectives(resp));
    final broken = _isBrokenNegative404(
      cc,
      effectiveTtl: effectiveTtl,
      usesContentHash: usesContentHash,
    );
    return _GradedFinding(
      finding: finding,
      severity: broken ? .fail : .warn,
      reason: broken ? .negative404Broken : .negative404Suboptimal,
      headerSummary: headerSummary,
      rawCacheControl: rawCc,
      effectiveTtlSeconds: effectiveTtl,
    );
  }

  _GradedFinding _gradeNegative404WithoutResponse(
    CheckFinding finding, {
    required bool usesContentHash,
    required String headerSummary,
  }) {
    final broken =
        finding.severity == .fail &&
        (usesContentHash ||
            strictContentHash ||
            finding.message.toLowerCase().contains('immutable'));
    return _GradedFinding(
      finding: finding,
      severity: broken ? .fail : .warn,
      reason: broken ? .negative404Broken : .negative404Suboptimal,
      headerSummary: headerSummary,
    );
  }

  bool _isBrokenNegative404(
    CacheDirectives cc, {
    required int effectiveTtl,
    required bool usesContentHash,
  }) {
    if (cc.immutable || effectiveTtl > boundedMutableMaxAgeSeconds) return true;
    return (usesContentHash || strictContentHash) &&
        effectiveTtl > maxShort404MaxAgeSeconds;
  }

  AuditFinding _buildGitHubPagesHostFinding(
    List<_GradedFinding> hostLocked, {
    required bool usesContentHash,
  }) {
    final paths = hostLocked
        .map((_GradedFinding g) => g.finding.path)
        .toSet()
        .toList();
    final severity = _worstSeverity(hostLocked);
    final observedCc = _observedCacheControl(hostLocked) ?? 'max-age=600';

    if (severity == .fail) {
      return AuditFinding(
        id: .hostLockedCacheControl,
        severity: .fail,
        owner: .platform,
        title:
            'GitHub Pages fixed Cache-Control ($observedCc) violates strict '
            '--content-hash rules',
        detail:
            'GitHub Pages enforces fixed Cache-Control "$observedCc" across '
            '${paths.length} path(s) (${paths.join(', ')}), preventing '
            'max-age=0 entrypoints and 1-year immutable hashed assets.',
        remediation:
            'Host on Firebase Hosting, Cloudflare Pages, Netlify, or Vercel '
            'to satisfy strict --content-hash Cache-Control rules.',
      );
    }

    if (severity == .info) {
      return AuditFinding(
        id: .hostLockedCacheControl,
        severity: .info,
        owner: .platform,
        title:
            'GitHub Pages fixed Cache-Control ($observedCc) is functional '
            'but optimizable',
        detail:
            'GitHub Pages enforces fixed Cache-Control "$observedCc" across '
            '${paths.length} path(s) (${paths.join(', ')}). Content-hashed '
            'filenames prevent cross-file version skew, so caching works '
            'reliably—it simply delays deploy pickup by up to 10 minutes and '
            'cannot use 1-year immutable asset caching.',
        remediation:
            'Optional optimization: stay on GitHub Pages if 10-minute TTLs '
            'are acceptable, or move to Firebase Hosting, Cloudflare Pages, '
            'Netlify, or Vercel for max-age=0 entrypoints and 1-year '
            'immutable hashed assets.',
      );
    }

    final scopeLabel = usesContentHash
        ? '${paths.length} path(s) including unhashed artifacts'
        : '${paths.length} unhashed path(s)';
    return AuditFinding(
      id: .hostLockedCacheControl,
      severity: .warn,
      owner: .platform,
      title:
          'GitHub Pages fixed Cache-Control ($observedCc) across $scopeLabel',
      detail:
          'GitHub Pages enforces fixed Cache-Control "$observedCc" across '
          '${paths.join(', ')}. Steady-state caching works (not broken), but '
          'unhashed files can expire independently across a deploy, creating '
          'a bounded 10-minute version-skew window.',
      remediation:
          'Build with "flutter build web --wasm --web-content-hash" to '
          'eliminate cross-file version skew on GitHub Pages; migrate to '
          'Firebase Hosting, Cloudflare Pages, Netlify, or Vercel only if you '
          'also want custom TTLs (max-age=0 entrypoints + 1-year immutable '
          'assets).',
    );
  }

  AuditFinding _buildGroupedFinding(
    List<_GradedFinding> group, {
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
  }) {
    final first = group.first;
    final ruleId = first.finding.ruleId;
    final severity = first.severity;
    final paths = group
        .map((_GradedFinding g) => g.finding.path)
        .toSet()
        .toList();
    final pathLabel = paths.length == 1
        ? paths.single
        : '${paths.length} paths';

    final copy = _isStrictNonPoisonFail(first)
        ? _strictViolationCopy(
            first,
            pathLabel: pathLabel,
            pathsJoined: paths.join(', '),
            detectedPlatform: detectedPlatform,
          )
        : _copyForGroup(
            group,
            pathLabel: pathLabel,
            pathsJoined: paths.join(', '),
            detectedPlatform: detectedPlatform,
            usesContentHash: usesContentHash,
          );
    return AuditFinding(
      id: ruleId,
      severity: severity,
      owner: .app,
      title: copy.title,
      detail: copy.detail,
      remediation: copy.remediation,
    );
  }

  bool _isStrictNonPoisonFail(_GradedFinding graded) =>
      strictContentHash &&
      graded.severity == .fail &&
      const <_CacheReason>{
        .mutableShortTtl,
        .mutableSuboptimalTtl,
        .mutableMissingHeader,
        .mutableAmbiguousHeader,
        .hashedOptimizableTtl,
        .hashedUncached,
        .hashedShortTtl,
      }.contains(graded.reason);

  static ({String title, String detail, String? remediation})
  _strictViolationCopy(
    _GradedFinding first, {
    required String pathLabel,
    required String pathsJoined,
    required HostPlatform detectedPlatform,
  }) {
    final isHashed = _isHashedCacheRule(first.finding);
    return (
      title: 'Strict --content-hash caching violation ($pathLabel)',
      detail:
          '$pathsJoined: ${first.headerSummary}. Strict --content-hash mode '
          'requires ${isHashed ? 'public, max-age=31536000, immutable on '
                    'hashed assets' : 'max-age=0 revalidation on entrypoints '
                    'and unhashed manifests'}.',
      remediation: isHashed
          ? 'Set "Cache-Control: public, max-age=31536000, immutable" on '
                'content-hashed assets.'
          : _mutableRemediation(detectedPlatform),
    );
  }

  ({String title, String detail, String? remediation}) _copyForGroup(
    List<_GradedFinding> group, {
    required String pathLabel,
    required String pathsJoined,
    required HostPlatform detectedPlatform,
    required bool usesContentHash,
  }) {
    final first = group.first;
    final ruleId = first.finding.ruleId;
    final ttl = first.effectiveTtlSeconds;
    final mutableRem = _mutableRemediation(detectedPlatform);
    const hashedRem =
        'Set "Cache-Control: public, max-age=31536000, immutable" on '
        'content-hashed assets.';

    return switch (first.reason) {
      .mutableShortTtl => (
        title: 'Optimizable entrypoint Cache-Control ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Content-hashed assets '
            'prevent cross-file skew, so short TTLs (<= 10m) work safely but '
            'delay new deployments by up to ${ttl ?? 600}s.',
        remediation: mutableRem,
      ),
      .mutableSuboptimalTtl => (
        title: 'Suboptimal Cache-Control ($pathLabel)',
        detail: _mutableSuboptimalDetail(
          pathsJoined: pathsJoined,
          headerSummary: first.headerSummary,
          ttl: ttl ?? 3600,
          isHashedEntrypoint:
              usesContentHash && _isHashedBuildEntrypoint(first.finding),
        ),
        remediation: mutableRem,
      ),
      .mutableMissingHeader => (
        title: 'Missing Cache-Control header ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}; browsers fall back to '
            'heuristic freshness (RFC 9111 Section 4.2.2).',
        remediation: mutableRem,
      ),
      .mutableAmbiguousHeader => (
        title: 'Ambiguous Cache-Control on mutable resource ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Explicitly set '
            '"max-age=0, must-revalidate" (and matching CDN-Cache-Control '
            'when set) without conflicting or implicit-TTL directives.',
        remediation: mutableRem,
      ),
      .mutablePoison => (
        title: 'Cache poisoning risk on mutable resource ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Caching mutable entrypoints '
            'or unhashed assets with immutable or > 1h TTL can pin stale app '
            'versions.',
        remediation: mutableRem,
      ),
      .hashedMissingImmutable => (
        title: 'Hashed asset missing immutable directive ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Long max-age already caches '
            'in Chrome without reload revalidation; adding "immutable" also '
            'skips reload revalidation in Firefox and Safari (RFC 8246).',
        remediation: hashedRem,
      ),
      .hashedOptimizableTtl => (
        title: 'Optimizable hashed asset Cache-Control ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Repeat visits cache within '
            'the ${ttl ?? 600}s window, but raising to 1-year immutable '
            'avoids avoidable revalidation.',
        remediation: hashedRem,
      ),
      .hashedUncached => (
        title: 'Hashed asset caching disabled or private ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary}. Content-hashed assets are '
            'safe to cache long-term; no-store, no-cache, private, or '
            'max-age=0 forfeits repeat-visit and shared CDN caching.',
        remediation: hashedRem,
      ),
      .hashedShortTtl => (
        title: 'Hashed asset Cache-Control TTL is very short ($pathLabel)',
        detail:
            '$pathsJoined: ${first.headerSummary} (${ttl ?? 0}s). Capping '
            'content-hashed assets below 10 minutes forfeits most repeat-visit '
            'caching.',
        remediation: hashedRem,
      ),
      .negative404Suboptimal => (
        title: _negative404SuboptimalTitle(
          pathLabel: pathLabel,
          usesContentHash: usesContentHash,
        ),
        detail: _negative404SuboptimalDetail(
          pathsJoined: pathsJoined,
          headerSummary: first.headerSummary,
          ttl: ttl,
          usesContentHash: usesContentHash,
        ),
        remediation: _negative404Remediation(detectedPlatform),
      ),
      .negative404Broken => (
        title: 'Aggressive 404 negative caching ($pathLabel)',
        detail: group.length == 1
            ? first.finding.message
            : '$pathsJoined: ${first.finding.message}',
        remediation: _negative404Remediation(detectedPlatform),
      ),
      .firebaseEdgePass => (
        title: 'Firebase Hosting edge caching bypassed ($pathLabel)',
        detail: group.length == 1
            ? first.finding.message
            : '$pathsJoined: ${first.finding.message}',
        remediation:
            'Use "Cache-Control: max-age=0, must-revalidate" instead of '
            'no-cache, no-store, or private on Firebase Hosting.',
      ),
      .httpError || .generic => (
        title: '${ruleId.code} ($pathLabel)',
        detail: group.length == 1
            ? first.finding.message
            : '$pathsJoined: ${first.finding.message}',
        remediation: null,
      ),
    };
  }

  static String _mutableSuboptimalDetail({
    required String pathsJoined,
    required String headerSummary,
    required int ttl,
    required bool isHashedEntrypoint,
  }) {
    final impact = isHashedEntrypoint
        ? 'delays new deployments by up to ${ttl}s'
        : 'creates up to a ${ttl}s cross-file version-skew window across '
              'deploys';
    return '$pathsJoined: $headerSummary. Caching works in steady state, but '
        '$impact.';
  }

  static String _negative404SuboptimalTitle({
    required String pathLabel,
    required bool usesContentHash,
  }) => usesContentHash
      ? 'Short 404 negative caching ($pathLabel)'
      : 'Short or unhashed 404 negative caching ($pathLabel)';

  static String _negative404SuboptimalDetail({
    required String pathsJoined,
    required String headerSummary,
    required int? ttl,
    required bool usesContentHash,
  }) {
    if (usesContentHash) {
      final window = ttl != null ? ' (${ttl}s)' : '';
      return '$pathsJoined: $headerSummary. Short 404 caching$window can '
          'briefly pin transient missing-asset errors during deployments.';
    }
    return '$pathsJoined: $headerSummary. Tighten 404 caching to max-age=0 '
        'before enabling --web-content-hash so transient 404s cannot stick.';
  }

  static String _mutableRemediation(HostPlatform detectedPlatform) =>
      detectedPlatform == .firebase
      ? 'Add a {"source": "**"} rule with "Cache-Control: max-age=0, '
            'must-revalidate" in firebase.json to override Firebase Hosting\'s '
            '3600s default while keeping Fastly edge 304s.'
      : 'Set "Cache-Control: max-age=0, must-revalidate" (or "no-cache") on '
            'mutable entrypoints and unhashed manifests.';

  static String _negative404Remediation(HostPlatform detectedPlatform) =>
      detectedPlatform == .firebase
      ? 'Add a {"source": "404.html"} rule with "Cache-Control: max-age=0, '
            'must-revalidate" in firebase.json.'
      : 'Serve 404 responses with "Cache-Control: no-cache" or "max-age=0, '
            'must-revalidate".';

  static CachingPosture _computePosture(List<AuditFinding> findings) {
    var posture = CachingPosture.optimal;
    for (final f in findings) {
      if (f.category != .caching) continue;
      switch (f.severity) {
        case .fail:
          return .broken;
        case .warn:
          posture = .suboptimal;
        case .info when posture == .optimal:
          posture = .optimizable;
        case .info || .ok:
          break;
      }
    }
    return posture;
  }

  static bool _isHttpError(CheckFinding finding, http.Response? resp) =>
      finding.message.startsWith('Returned HTTP ') ||
      (resp != null &&
          resp.statusCode >= 400 &&
          finding.ruleId != .negativeCache404);

  static bool _isHashedBuildEntrypoint(CheckFinding finding) =>
      finding.ruleId == .indexCacheHeader ||
      finding.ruleId == .bootstrapCacheHeader ||
      (finding.ruleId == .mutableAssetCacheHeader &&
          finding.path == 'precache_manifest.json');

  static bool _isHashedCacheRule(CheckFinding finding) =>
      finding.ruleId == .hashedManifestCacheHeader ||
      (finding.ruleId == .hashedAssetCacheHeader &&
          isContentHashedPath(finding.path));

  static int? _worstMutableTtl(CacheDirectives cc, CacheDirectives? cdnCc) {
    int? worst;
    void consider(int? ttl) {
      if (ttl == null || ttl <= 0) return;
      worst = worst == null ? ttl : math.max(worst!, ttl);
    }

    if (!cc.noCache && !cc.noStore) {
      consider(cc.maxAge);
      consider(cc.sMaxAge);
    }
    if (cdnCc != null &&
        !cdnCc.isSharedEdgeRevalidatingOrZero &&
        !cdnCc.noCache &&
        !cdnCc.noStore) {
      consider(cdnCc.sMaxAge ?? cdnCc.maxAge);
    }
    return worst;
  }

  static int _maxNegativeCacheTtl(CacheDirectives cc, CacheDirectives? cdnCc) {
    var best = 0;
    void consider(int? ttl) {
      if (ttl != null && ttl > best) best = ttl;
    }

    if (!cc.noCache && !cc.noStore) {
      consider(cc.maxAge);
      consider(cc.sMaxAge);
    }
    if (cdnCc != null && !cdnCc.noCache && !cdnCc.noStore) {
      consider(cdnCc.sMaxAge ?? cdnCc.maxAge);
    }
    return best;
  }

  static int? _effectiveHashedTtl(CacheDirectives cc) {
    final maxAge = cc.maxAge;
    if (maxAge == null) return null;
    final sMaxAge = cc.sMaxAge;
    if (sMaxAge == null) return maxAge;
    return math.min(maxAge, sMaxAge);
  }

  static FindingSeverity _worstSeverity(List<_GradedFinding> items) {
    var worst = FindingSeverity.info;
    for (final item in items) {
      if (item.severity == .fail) return .fail;
      if (item.severity == .warn) worst = .warn;
    }
    return worst;
  }

  static String? _observedCacheControl(List<_GradedFinding> items) {
    for (final item in items) {
      final raw = item.rawCacheControl;
      if (raw != null && raw.isNotEmpty) return raw;
    }
    return null;
  }

  static String _formatHeaderSummary(http.Response? resp) {
    if (resp == null) return 'unknown Cache-Control';
    final rawCc = _header(resp, 'cache-control')?.trim();
    final rawCdn = _header(resp, 'cdn-cache-control')?.trim();
    final rawSurrogate = _header(resp, 'surrogate-control')?.trim();
    final parts = <String>[
      if (rawCc != null && rawCc.isNotEmpty)
        'Cache-Control: "$rawCc"'
      else
        'missing Cache-Control',
      if (rawCdn != null && rawCdn.isNotEmpty) 'CDN-Cache-Control: "$rawCdn"',
      if (rawSurrogate != null && rawSurrogate.isNotEmpty)
        'Surrogate-Control: "$rawSurrogate"',
    ];
    return parts.join(', ');
  }

  static String? _header(http.Response resp, String lowerName) {
    final direct = resp.headers[lowerName];
    if (direct != null) return direct;
    for (final MapEntry(:key, :value) in resp.headers.entries) {
      if (key.toLowerCase() == lowerName) return value;
    }
    return null;
  }
}
