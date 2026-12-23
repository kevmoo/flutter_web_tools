import 'wasm_inspector.dart';

/// Whether a finding is actionable by the application owner or reflects an
/// upstream Flutter/Dart/browser platform rough edge.
enum FindingOwner { app, platform }

/// Severity level for Tier 0 static audit findings.
enum FindingSeverity { ok, info, warn, fail }

/// Four-level HTTP caching header health posture for Tier 0 static audits.
enum CachingPosture { optimal, optimizable, suboptimal, broken }

/// Functional category for structured audit findings.
enum FindingCategory {
  a11y,
  boot,
  build,
  caching,
  compression,
  fonts,
  headers,
  http,
  ime,
  metadata,
  network,
  performance,
  runtime,
  size,
  sourcemaps,
  wasm,
  wrapper,
}

/// Canonical typed identifier for every check rule and audit finding.
enum const FindingId(final String code, final FindingCategory category) {
  // URL check / HTTP caching & protocol rules (`UrlChecker`).
  indexCacheHeader('F-01', .caching),
  bootstrapCacheHeader('F-02', .caching),
  hashedAssetCacheHeader('F-03', .caching),
  hashedManifestCacheHeader('F-04', .caching),
  spaRewritePoisoning('F-05', .caching),
  negativeCache404('F-06', .caching),
  mutableAssetCacheHeader('F-07', .caching),
  precacheManifestIntegrity('F-08', .caching),
  firebaseFastlyCachePass('F-12', .caching),
  revalidationValidators('R-01', .caching),
  conditionalRevalidation304('R-02', .caching),
  wasmMimeType('M-01', .http),
  javascriptMimeType('M-02', .http),
  payloadCompression('C-01', .compression),
  varyAcceptEncoding('C-02', .caching),
  wasmBuildTarget('W-01', .build),

  // Caching header scale summaries (`CachingHeaderGrader`).
  cachingOk('CH-OK', .caching),
  unhashedContent('CH-01', .caching),
  hostLockedCacheControl('CH-HOST-01', .caching),

  // Tier 0 static audit findings (`StaticAuditor`).
  landingHttpError('HTTP-01', .http),
  wrapperIframeEmbed('WR-01', .wrapper),
  cloudflareRocketLoader('WR-02', .wrapper),
  wrapperNeedsTier1('WR-03', .wrapper),
  externalCdnCanvasKit('CK-01', .build),
  missingCoopCoep('HD-01', .headers),
  skwasmForcedSingleThreaded('HD-02', .headers),
  missingHtmlLang('A11Y-HTML-01', .a11y),
  viewportZoomRestriction('A11Y-HTML-02', .a11y),
  missingGstaticPreconnect('NET-01', .network),
  defaultTemplateMetadata('META-01', .metadata),
  largeMainWasmPayload('SZ-01', .size),
  uncompressedSelfHostedEngine('SZ-02', .size),
  unusedLocalCanvasKit('SZ-03', .size),
  largeMainJsPayload('SZ-04', .size),
  invalidWasmBinary('WI-00', .wasm),
  unstrippedWasmNameSection('WI-01', .wasm),
  missingJsStringBuiltins('WI-02', .wasm),
  wasmJsTagExceptions('WI-03', .wasm),
  embeddedWasmFonts('WI-04', .wasm),
  embeddedWasmBase64Blobs('WI-05', .wasm),
  embeddedWasmSvgPaths('WI-06', .wasm),
  embeddedWasmSyntaxGrammar('WI-07', .wasm),
  largeAppWasmStrings('WI-08', .wasm),
  engineWasmUnicodeTables('WI-09', .wasm),
  heavyEagerFontManifest('FN-01', .fonts),
  uncompressedFonts('FN-02', .fonts),
  publicSourceMaps('SM-01', .sourcemaps),

  // Tier 1 live Chrome CDP probe findings (`CdpProbe`).
  probeWrapperResolved('PR-WR-01', .wrapper),
  probeFlutterBootTimeout('PR-BOOT-01', .boot),
  probeMainThreadLongTasks('PR-BOOT-02', .performance),
  probeSoftwareWebGl('PR-BOOT-03', .runtime),
  probeConsoleErrors('PR-BOOT-04', .runtime),
  probeFailedRequests('PR-BOOT-05', .network),
  probeSkwasmSingleThreaded('PR-RT-01', .runtime),
  probeDuplicateFontFetches('PR-NET-01', .fonts),
  probeDuplicateAssetFetches('PR-NET-02', .network),
  probeLargeNonCodeAssets('PR-NET-03', .network),
  probeExcessive304Revalidations('PR-CH-01', .caching),
  probeUncachedWarmPayloads('PR-CH-02', .caching),
  probeWarmCacheOk('PR-CH-OK', .caching),
  probeKeyboardFocusTrap('PR-A11Y-01', .a11y),
  probeStutteredA11yLabels('PR-A11Y-02', .a11y),
  probeUnlabeledInputs('PR-A11Y-03', .a11y),
  probeMissingHeadingRole('PR-A11Y-04', .a11y),
  probeRootWrappingMenubar('PR-A11Y-05', .a11y),
  probeSilentReparentBlur('PR-A11Y-06', .a11y),
  probeM3FocusContrastCeiling('PR-A11Y-07', .a11y),
  probeFocusContrastLow('PR-A11Y-08', .a11y),
  probeFocusSamplingSkipped('PR-A11Y-09', .a11y),
  probeUnlabeledInteractive('PR-A11Y-10', .a11y),
  probeSmallHitTarget('PR-A11Y-11', .a11y),
  probeFocusContrastOk('PR-A11Y-FOCUS-OK', .a11y),
  probeOffscreenImeTrap('PR-IME-01', .ime);

  /// Static finding IDs that this runtime finding supersedes in merged audits.
  Set<FindingId> get supersedes => switch (this) {
    probeSkwasmSingleThreaded => const <FindingId>{missingCoopCoep},
    _ => const <FindingId>{},
  };

  static final Map<String, FindingId> _byCode = <String, FindingId>{
    for (final value in values) value.code: value,
  };

  /// Looks up a [FindingId] by its wire [code], returning `null` if unknown.
  static FindingId? tryParse(String code) => _byCode[code];
}

/// One structured finding emitted by the static auditor or live Chrome probe.
final class const AuditFinding({
  required final FindingId id,
  required final FindingSeverity severity,
  required final FindingOwner owner,
  required final String title,
  required final String detail,
  final String? remediation,
  final String? upstreamIssue,

  /// Estimated user download or runtime byte impact (omitted for unfetched
  /// origin artifacts such as unused `canvaskit/` files or `.map` files).
  final int? impactBytes,
}) {
  FindingCategory get category => id.category;

  Map<String, Object?> toJson() => <String, Object?>{
    'id': id.code,
    'severity': severity.name,
    'owner': owner.name,
    'category': category.name,
    'title': title,
    'detail': detail,
    'remediation': ?remediation,
    'upstream_issue': ?upstreamIssue,
    'impact_bytes': ?impactBytes,
  };
}

/// Decoded and compressed wire sizes for a key web payload artifact.
final class const PayloadSizeEntry({
  required final String path,
  required final String kind,
  final int? decodedBytes,
  final int? gzipWireBytes,
  final int? brotliWireBytes,
  final String? brotliEncoding,
}) {
  Map<String, Object?> toJson() => <String, Object?>{
    'path': path,
    'kind': kind,
    'decoded_bytes': ?decodedBytes,
    'gzip_wire_bytes': ?gzipWireBytes,
    'brotli_wire_bytes': ?brotliWireBytes,
    'brotli_encoding': ?brotliEncoding,
  };
}

/// Summary of parsed `_flutter.buildConfig` and runtime bootstrap settings.
final class const BuildConfigSummary({
  final String? engineRevision,
  required final List<String> compileTargets,
  required final List<String> renderers,
  required final bool hasDart2Wasm,
  required final bool hasDart2Js,
  final bool? useLocalCanvasKit,
  final String? canvasKitBaseUrl,
  final int wasmHashesCount = 0,
  final bool deferredWasmSplitDetected = false,
  final List<String> deferredWasmHints = const <String>[],
  final bool forceSingleThreadedSkwasm = false,
  final bool usesContentHash = false,
}) {
  /// Whether Flutter's default `gstatic.com` CanvasKit/Skwasm CDN is expected
  /// to serve engine runtimes at boot (no local `useLocalCanvasKit: true` and
  /// no non-`gstatic.com` `canvasKitBaseUrl`).
  bool get usesGstaticCanvasKitCdn {
    if (useLocalCanvasKit == true) return false;
    final customUrl = canvasKitBaseUrl;
    if (customUrl != null) {
      final host = Uri.tryParse(customUrl)?.host.toLowerCase() ?? '';
      return host == 'gstatic.com' || host.endsWith('.gstatic.com');
    }
    return engineRevision != null;
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'engine_revision': ?engineRevision,
    'compile_targets': compileTargets,
    'renderers': renderers,
    'has_dart2wasm': hasDart2Wasm,
    'has_dart2js': hasDart2Js,
    'use_local_canvaskit': ?useLocalCanvasKit,
    'canvaskit_base_url': ?canvasKitBaseUrl,
    if (wasmHashesCount > 0) 'wasm_hashes_count': wasmHashesCount,
    'deferred_wasm_split_detected': deferredWasmSplitDetected,
    if (deferredWasmHints.isNotEmpty)
      'deferred_wasm_hints': deferredWasmHints.take(5).toList(),
    'force_single_threaded_skwasm': forceSingleThreadedSkwasm,
    'uses_content_hash': usesContentHash,
  };
}

/// Cross-origin isolation and platform headers observed on the landing page.
final class const SecurityHeadersSummary({
  required final String detectedPlatform,
  final String? coop,
  final String? coep,
  required final bool crossOriginIsolated,
}) {
  Map<String, Object?> toJson() => <String, Object?>{
    'detected_platform': detectedPlatform,
    'coop': ?coop,
    'coep': ?coep,
    'cross_origin_isolated': crossOriginIsolated,
  };
}

/// Summary of `FontManifest.json` eager font assets and sizes.
final class const FontAuditSummary({
  required final String manifestPath,
  required final int familyCount,
  required final int fontAssetCount,
  required final int probedFontCount,
  required final int totalWireBytes,
  final String wireEncoding = 'none',
  required final int embeddedTtfCount,
  required final List<String> sampleAssets,
}) {
  /// Brotli wire bytes when all probed fonts were served with `br`; otherwise
  /// `0`. Prefer [totalWireBytes] and [wireEncoding].
  int get totalBrotliBytes => wireEncoding == 'br' ? totalWireBytes : 0;

  Map<String, Object?> toJson() => <String, Object?>{
    'manifest_path': manifestPath,
    'family_count': familyCount,
    'font_asset_count': fontAssetCount,
    'probed_font_count': probedFontCount,
    'total_wire_bytes': totalWireBytes,
    'wire_encoding': wireEncoding,
    'embedded_ttf_count': embeddedTtfCount,
    if (sampleAssets.isNotEmpty) 'sample_assets': sampleAssets.take(6).toList(),
  };
}

/// Result of verifying a `sourceMappingURL` target via `HEAD` (with `GET`
/// fallback when `HEAD` returns `405` or `501`).
final class const SourceMapProbe({
  required final String artifactPath,
  required final String sourceMappingUrl,
  required final String resolvedUrl,
  required final bool reachable,
  final int? statusCode,
  final int? contentLengthBytes,
  final bool leaksLocalPaths = false,
  final String? leakedPathPrefix,
}) {
  Map<String, Object?> toJson() => <String, Object?>{
    'artifact_path': artifactPath,
    'source_mapping_url': sourceMappingUrl,
    'resolved_url': resolvedUrl,
    'reachable': reachable,
    'status_code': ?statusCode,
    'content_length_bytes': ?contentLengthBytes,
    if (leaksLocalPaths) 'leaks_local_paths': true,
    'leaked_path_prefix': ?leakedPathPrefix,
  };
}

/// Complete Tier 0 static audit report.
final class const StaticAuditReport({
  required final String url,
  required final String finalUrl,
  required final String wrapperKind,
  required final bool needsTier1WrapperResolution,
  final Map<String, Object?>? wrapperDetails,
  final BuildConfigSummary? buildConfig,
  required final SecurityHeadersSummary headers,
  final CachingPosture? cachingPosture,
  final List<PayloadSizeEntry> payloadSizes = const <PayloadSizeEntry>[],
  final WasmInspectionResult? wasmInspection,
  final FontAuditSummary? fontAudit,
  final List<SourceMapProbe> sourceMaps = const <SourceMapProbe>[],
  required final List<AuditFinding> findings,
}) {
  bool get hasFailures => hasFindingSeverity(findings, .fail);

  bool get hasWarnings => hasFindingSeverity(findings, .warn);

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    if (finalUrl != url) 'final_url': finalUrl,
    'wrapper_kind': wrapperKind,
    'needs_tier1_wrapper_resolution': needsTier1WrapperResolution,
    'wrapper_details': ?wrapperDetails,
    'build_config': ?buildConfig?.toJson(),
    'headers': headers.toJson(),
    'caching_posture': ?cachingPosture?.name,
    if (payloadSizes.isNotEmpty)
      'payload_sizes': payloadSizes
          .map((PayloadSizeEntry e) => e.toJson())
          .toList(),
    'wasm_inspection': ?wasmInspection?.toJson(),
    'font_audit': ?fontAudit?.toJson(),
    if (sourceMaps.isNotEmpty)
      'source_maps': sourceMaps.map((SourceMapProbe s) => s.toJson()).toList(),
    'findings': findings.map((AuditFinding f) => f.toJson()).toList(),
    'summary': buildFindingsSummary(findings),
  };
}

/// Returns `true` if any entry in [findings] has [severity].
bool hasFindingSeverity(
  List<AuditFinding> findings,
  FindingSeverity severity,
) => findings.any((AuditFinding f) => f.severity == severity);

/// Builds the standard JSON `summary` map for [findings].
Map<String, int> buildFindingsSummary(List<AuditFinding> findings) {
  final app = _countActionableByOwner(findings, .app);
  final platform = _countActionableByOwner(findings, .platform);
  return <String, int>{
    'total_findings': findings.length,
    'actionable_findings': app + platform,
    'fail': _countSeverity(findings, .fail),
    'warn': _countSeverity(findings, .warn),
    'info': _countSeverity(findings, .info),
    'ok': _countSeverity(findings, .ok),
    'app_findings': app,
    'platform_findings': platform,
  };
}

int _countSeverity(List<AuditFinding> findings, FindingSeverity severity) =>
    findings.where((AuditFinding f) => f.severity == severity).length;

int _countActionableByOwner(List<AuditFinding> findings, FindingOwner owner) =>
    findings
        .where((AuditFinding f) => f.owner == owner && f.severity != .ok)
        .length;
