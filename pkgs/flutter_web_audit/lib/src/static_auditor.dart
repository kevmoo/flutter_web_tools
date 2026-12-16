import 'dart:convert';
import 'dart:typed_data';

import 'build_config_parser.dart';
import 'caching_scale.dart';
import 'findings.dart';
import 'http_fetcher.dart';
import 'url_checker.dart';
import 'wasm_inspector.dart';
import 'wrapper_detector.dart';

typedef _SourceMapCandidate = ({
  String artifactPath,
  String rawUrl,
  bool speculative,
});

/// Tier 0 pure-HTTP static auditor for deployed Flutter web applications.
final class StaticAuditor {
  StaticAuditor({
    this.requireWasm = true,
    this.strictContentHash = false,
    this.allowPrivateIps = false,
    this.timeout = const Duration(seconds: 15),
  }) : _fetcher = HttpFetcher(
         allowPrivateIps: allowPrivateIps,
         timeout: timeout,
       );

  final HttpFetcher _fetcher;
  final bool requireWasm;
  final bool strictContentHash;
  final bool allowPrivateIps;
  final Duration timeout;

  static const int _maxProbedFonts = 32;
  static const int _largeEntrypointWireBytes = 1536 * 1024;
  static const int _largeFontTotalBytes = 512 * 1024;
  static const int _minCompressedFontBytes = 1024;
  static const int _largeImportedStringsBytes = 256 * 1024;
  static const int _svgWarnBytes = 64 * 1024;
  static const int _svgInfoBytes = 16 * 1024;

  static final RegExp _jsSourceMapComment = RegExp(
    r'//[ \t]*[#@][ \t]*sourceMappingURL=([^\s*]+)',
  );
  static final RegExp _htmlCommentPattern = RegExp(r'<!--[\s\S]*?-->');
  static final RegExp _htmlOpenTag = RegExp(
    r'<html\b[^>]*>',
    caseSensitive: false,
  );
  static final RegExp _htmlLangAttr = RegExp(
    r'''(?:^|\s)lang\s*=\s*'''
    r'''(?:["'][A-Za-z]{2,}[^"']*["']|[A-Za-z]{2,}(?=[\s/>]))''',
    caseSensitive: false,
  );
  static final RegExp _viewportMetaTag = RegExp(
    r'''<meta\b[^>]*\bname\s*=\s*["']?viewport["']?[^>]*>''',
    caseSensitive: false,
  );
  static final RegExp _viewportZoomBlocked = RegExp(
    r'user-scalable\s*=\s*(?:no|0)\b|maximum-scale\s*=\s*1(?:\.0+)?\b',
    caseSensitive: false,
  );
  static final RegExp _gstaticPreconnect = RegExp(
    r'<link\b[^>]*\brel\s*=\s*'
    r'''(?:["'][^"']*(?:preconnect|dns-prefetch)[^"']*["']|'''
    r'(?:preconnect|dns-prefetch)\b)[^>]*gstatic\.com|'
    r'<link\b[^>]*gstatic\.com[^>]*\brel\s*=\s*'
    r'''(?:["'][^"']*(?:preconnect|dns-prefetch)|'''
    r'(?:preconnect|dns-prefetch)\b)',
    caseSensitive: false,
  );
  static final RegExp _defaultFlutterDescription = RegExp(
    r'''content\s*=\s*["']A new Flutter project\.["']''',
    caseSensitive: false,
  );
  static final RegExp _localPathLeakPattern = RegExp(
    r'(?:file://)?(?:/Users/|/home/|[A-Za-z]:[/\\]{1,2}Users[/\\]{1,2})',
  );
  static final RegExp _xssiPrefixPattern = RegExp(
    r"^\)\]\}'[^\r\n]*(?:\r\n|\r|\n)",
  );
  static final RegExp _sourceMapVersion3Pattern = RegExp(
    r'"version"\s*:\s*3(?:\s*[,}]|$)',
  );
  static final RegExp _sourceMapBodyKeyPattern = RegExp(
    r'"(?:sources|mappings|sections)"\s*:',
  );
  static final RegExp _contentRangeTotalPattern = RegExp(r'/(\d+)\s*$');

  void close() {
    _fetcher.close();
  }

  /// Audits [rawUrl] using pure HTTP probes, Wasm binary inspection, and
  /// manifest analysis without launching a browser.
  Future<StaticAuditReport> audit(String rawUrl) async {
    final targetUri = _parseTargetUri(rawUrl);
    final landingResp = await _fetcher.fetchDecoded(targetUri);
    final findings = <AuditFinding>[];

    if (landingResp.statusCode >= 400) {
      return _httpErrorReport(rawUrl, landingResp, findings);
    }

    final baseUri = _directoryBaseUri(landingResp.finalUri);
    final wrapper = WrapperDetector.detect(landingResp.body, baseUri: baseUri);
    _recordWrapperFindings(wrapper, findings);

    if (wrapper.needsTier1WrapperResolution) {
      final headers = _buildSecurityHeaders(
        landingResp.headers,
        detectHostPlatform(landingResp.headers, uri: landingResp.finalUri),
      );
      return StaticAuditReport(
        url: rawUrl,
        finalUrl: landingResp.finalUri.toString(),
        wrapperKind: wrapper.kind.wireName,
        needsTier1WrapperResolution: true,
        wrapperDetails: wrapper.toJson(),
        headers: headers,
        findings: findings,
      );
    }

    final cache = <Uri, FetchedResponse>{
      landingResp.finalUri: landingResp,
      baseUri.resolve('index.html'): landingResp,
    };
    final checkReport = await _runUrlChecker(baseUri, cache);
    final artifacts = checkReport.artifacts;
    final usesContentHash =
        (artifacts?.hasHashedAssets ?? false) ||
        (artifacts?.hasPrecacheManifest ?? false);

    final headers = _buildSecurityHeaders(
      landingResp.headers,
      checkReport.detectedPlatform,
    );

    final bootstrapBody = wrapper.directLegacyDartJsPath != null
        ? ''
        : (artifacts?.bootstrapResponse?.body ?? '');
    final parsedInitial = BuildConfigParser.parse(
      bootstrapBody: bootstrapBody,
      indexHtml: landingResp.body,
      baseUri: baseUri,
      hasHashedAssets: artifacts?.hasHashedAssets ?? false,
      hasPrecacheManifest: artifacts?.hasPrecacheManifest ?? false,
    );

    final mjsResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsedInitial.jsSupportRuntimePath,
      cache: cache,
    );
    final parsed = mjsResp == null
        ? parsedInitial
        : BuildConfigParser.parse(
            bootstrapBody: bootstrapBody,
            indexHtml: landingResp.body,
            mjsBody: mjsResp.body,
            baseUri: baseUri,
            hasHashedAssets: artifacts?.hasHashedAssets ?? false,
            hasPrecacheManifest: artifacts?.hasPrecacheManifest ?? false,
          );

    final wasmResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsed.mainWasmPath,
      cache: cache,
    );
    final jsResp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: parsed.mainJsPath,
      cache: cache,
    );

    final payloadSizes = await _measurePayloadSizes(
      baseUri: baseUri,
      parsed: parsed,
      wasmResp: wasmResp,
      mjsResp: mjsResp,
      jsResp: jsResp,
      detectedPlatform: checkReport.detectedPlatform,
      findings: findings,
    );

    final cachingGrade =
        CachingHeaderGrader(strictContentHash: strictContentHash).grade(
          checkReport: checkReport,
          usesContentHash: usesContentHash,
          compressedPaths: _compressedArtifactPaths(payloadSizes),
        );
    findings.addAll(cachingGrade.findings);
    _recordBuildAndHeaderFindings(parsed.summary, headers, findings);
    _recordHtmlMetadataFindings(landingResp.body, parsed.summary, findings);

    final wasmInspection = _inspectWasm(wasmResp?.bodyBytes, findings);
    final fontAudit = await _auditFonts(
      baseUri: baseUri,
      fontManifestPath: parsed.fontManifestPath ?? 'assets/FontManifest.json',
      cache: cache,
      embeddedTtfCount: wasmInspection?.stringBloat.embeddedTtfCount ?? 0,
      findings: findings,
    );
    final sourceMaps = await _probeSourceMaps(
      baseUri: baseUri,
      parsed: parsed,
      wasmInspection: wasmInspection,
      bootstrapBody: bootstrapBody,
      mjsResp: mjsResp,
      jsResp: jsResp,
      findings: findings,
    );

    return StaticAuditReport(
      url: rawUrl,
      finalUrl: landingResp.finalUri.toString(),
      wrapperKind: wrapper.kind.wireName,
      needsTier1WrapperResolution: false,
      wrapperDetails: _shouldIncludeWrapperDetails(wrapper)
          ? wrapper.toJson()
          : null,
      buildConfig: parsed.summary,
      headers: headers,
      cachingPosture: cachingGrade.posture,
      payloadSizes: payloadSizes,
      wasmInspection: wasmInspection,
      fontAudit: fontAudit,
      sourceMaps: sourceMaps,
      findings: findings,
    );
  }

  static StaticAuditReport _httpErrorReport(
    String rawUrl,
    FetchedResponse landingResp,
    List<AuditFinding> findings,
  ) {
    final headers = _buildSecurityHeaders(
      landingResp.headers,
      detectHostPlatform(landingResp.headers, uri: landingResp.finalUri),
    );
    findings.add(
      AuditFinding(
        id: .landingHttpError,
        severity: .fail,
        owner: .app,
        title: 'Landing URL returned HTTP ${landingResp.statusCode}',
        detail:
            '${landingResp.finalUri} responded with HTTP '
            '${landingResp.statusCode}.',
        remediation:
            'Verify the target URL path and server routing configuration.',
      ),
    );
    return StaticAuditReport(
      url: rawUrl,
      finalUrl: landingResp.finalUri.toString(),
      wrapperKind: WrapperKind.unknown.wireName,
      needsTier1WrapperResolution: false,
      headers: headers,
      findings: findings,
    );
  }

  static Uri _parseTargetUri(String rawUrl) {
    final trimmed = rawUrl.trim();
    final parsed = Uri.tryParse(trimmed);
    if (parsed == null || !parsed.hasScheme || parsed.host.isEmpty) {
      throw FormatException('Invalid target URL: "$rawUrl"');
    }
    return parsed;
  }

  static Uri _directoryBaseUri(Uri finalUri) {
    var path = finalUri.path;
    if (path.endsWith('/index.html')) {
      path = path.substring(0, path.length - 'index.html'.length);
    } else if (!path.endsWith('/')) {
      path = '$path/';
    }
    return finalUri.replace(path: path, query: '', fragment: '');
  }

  static bool _shouldIncludeWrapperDetails(WrapperDetectionResult wrapper) =>
      wrapper.hasRocketLoader || wrapper.iframes.isNotEmpty;

  static SecurityHeadersSummary _buildSecurityHeaders(
    Map<String, String> headers,
    HostPlatform platform,
  ) {
    final coop = headers['cross-origin-opener-policy']?.trim();
    final coep = headers['cross-origin-embedder-policy']?.trim();
    final coopVal = coop?.split(';').first.trim().toLowerCase();
    final coepVal = coep?.split(';').first.trim().toLowerCase();
    final isolated =
        coopVal == 'same-origin' &&
        (coepVal == 'require-corp' || coepVal == 'credentialless');
    return SecurityHeadersSummary(
      detectedPlatform: platform.name,
      coop: coop,
      coep: coep,
      crossOriginIsolated: isolated,
    );
  }

  void _recordWrapperFindings(
    WrapperDetectionResult wrapper,
    List<AuditFinding> findings,
  ) {
    if (wrapper.hasRocketLoader) {
      findings.add(
        AuditFinding(
          id: .cloudflareRocketLoader,
          severity: .warn,
          owner: .app,
          title: 'Cloudflare Rocket Loader detected',
          detail:
              'Landing HTML includes Rocket Loader '
              '(${wrapper.rocketLoaderRewrittenScripts} rewritten script(s)), '
              'which defers and can break Flutter web bootstrap execution.',
          remediation:
              'Disable Rocket Loader for the Flutter app path or domain.',
        ),
      );
    }
    for (final iframe in wrapper.iframes) {
      _recordIframeFinding(iframe, findings);
    }
    if (wrapper.needsTier1WrapperResolution) {
      final hint = wrapper.spaShellHint != null
          ? ' (${wrapper.spaShellHint})'
          : '';
      findings.add(
        AuditFinding(
          id: .wrapperNeedsTier1,
          severity: .info,
          owner: .app,
          title: 'Non-standalone wrapper requires Tier 1 resolution',
          detail:
              'Landing HTML classified as "${wrapper.kind.wireName}"$hint; '
              'skipped root Flutter cache probes to avoid false F-02/F-05 '
              'failures.',
          remediation:
              'Escalate to Tier 1 Chrome CDP to resolve the active Flutter '
              'URL.',
        ),
      );
    }
  }

  static void _recordIframeFinding(
    IframeEmbedInfo iframe,
    List<AuditFinding> findings,
  ) {
    if (!iframe.isInert && !iframe.isEager) return;
    final notes = <String>[
      if (iframe.isInert) 'marked inert',
      if (iframe.isEager) 'eagerly loaded (missing loading="lazy")',
    ];
    findings.add(
      AuditFinding(
        id: .wrapperIframeEmbed,
        severity: .warn,
        owner: .app,
        title: 'Eager or inert iframe embed in landing HTML',
        detail: 'Iframe "${iframe.src}" is ${notes.join(' and ')}.',
        remediation:
            'Add loading="lazy" or defer mounting hidden/inert iframes until '
            'interaction to avoid upfront download and memory cost.',
      ),
    );
  }

  Future<CheckReport> _runUrlChecker(
    Uri baseUri,
    Map<Uri, FetchedResponse> cache,
  ) {
    final client = _fetcher.asHttpClient(cache: cache);
    return UrlChecker(
      baseUri.toString(),
      client: client,
      requireWasm: requireWasm,
    ).analyze();
  }

  static Set<String> _compressedArtifactPaths(
    List<PayloadSizeEntry> payloadSizes,
  ) => <String>{
    for (final entry in payloadSizes)
      if (_hasCompressedEncoding(entry.brotliEncoding) ||
          entry.gzipWireBytes != null)
        entry.path,
  };

  static void _recordBuildAndHeaderFindings(
    BuildConfigSummary config,
    SecurityHeadersSummary headers,
    List<AuditFinding> findings,
  ) {
    if (config.hasDart2Wasm && config.renderers.contains('skwasm')) {
      _recordSkwasmThreadingFinding(config, headers, findings);
    }

    if (config.useLocalCanvasKit == false) {
      findings.add(
        const AuditFinding(
          id: .externalCdnCanvasKit,
          severity: .info,
          owner: .app,
          title: 'External CDN CanvasKit/Skwasm runtime',
          detail:
              'useLocalCanvasKit is false; runtime binaries load from a '
              'third-party CDN.',
          remediation:
              'Self-host CanvasKit/Skwasm when using strict COEP or avoiding '
              'cross-origin connection setup.',
        ),
      );
    }
  }

  static void _recordSkwasmThreadingFinding(
    BuildConfigSummary config,
    SecurityHeadersSummary headers,
    List<AuditFinding> findings,
  ) {
    if (config.forceSingleThreadedSkwasm) {
      findings.add(
        const AuditFinding(
          id: .skwasmForcedSingleThreaded,
          severity: .info,
          owner: .app,
          title: 'Skwasm forced to single-threaded mode',
          detail:
              'forceSingleThreadedSkwasm is enabled; Skwasm runs on the main '
              'thread without SharedArrayBuffer.',
        ),
      );
      return;
    }
    if (headers.crossOriginIsolated) return;
    final isGitHubPages =
        headers.detectedPlatform == HostPlatform.githubPages.name;
    findings.add(
      AuditFinding(
        id: .missingCoopCoep,
        severity: .warn,
        owner: isGitHubPages ? .platform : .app,
        title: 'Missing COOP/COEP headers for multi-threaded Skwasm',
        detail:
            'COOP="${headers.coop ?? 'missing'}", '
            'COEP="${headers.coep ?? 'missing'}". Skwasm falls back to '
            'single-threaded rendering'
            '${isGitHubPages ? ' (GitHub Pages forbids custom COOP/COEP '
                      'headers).' : '.'}',
        remediation: isGitHubPages
            ? 'GitHub Pages does not support custom COOP/COEP headers; host '
                  'on Cloudflare Pages, Firebase Hosting, Netlify, or Vercel '
                  'to unlock multi-threaded Skwasm.'
            : 'Serve "Cross-Origin-Opener-Policy: same-origin" and '
                  '"Cross-Origin-Embedder-Policy: credentialless" (or '
                  '"require-corp") to unlock multi-threaded Skwasm.',
      ),
    );
  }

  static void _recordHtmlMetadataFindings(
    String rawIndexHtml,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final indexHtml = rawIndexHtml.replaceAll(_htmlCommentPattern, '');
    final htmlMatch = _htmlOpenTag.firstMatch(indexHtml);
    if (htmlMatch != null && !_htmlLangAttr.hasMatch(htmlMatch.group(0)!)) {
      findings.add(
        const AuditFinding(
          id: .missingHtmlLang,
          severity: .warn,
          owner: .app,
          title: 'Missing lang attribute on <html> element (WCAG 3.1.1)',
          detail:
              'Landing index.html opens <html> without a lang attribute '
              '(e.g. lang="en"), preventing screen readers from selecting the '
              'correct speech profile.',
          remediation:
              'Add lang="en" (or the app primary BCP 47 language) to '
              '<html> in web/index.html.',
        ),
      );
    }

    _recordViewportMetaFinding(indexHtml, findings);

    if (config.usesGstaticCanvasKitCdn &&
        !_gstaticPreconnect.hasMatch(indexHtml)) {
      findings.add(
        const AuditFinding(
          id: .missingGstaticPreconnect,
          severity: .info,
          owner: .app,
          title: 'Missing preconnect hint for gstatic.com CanvasKit/Skwasm CDN',
          detail:
              'flutter_bootstrap.js loads CanvasKit/Skwasm from '
              'https://www.gstatic.com without a matching <link '
              'rel="preconnect"> hint in index.html.',
          remediation:
              'Add <link rel="preconnect" href="https://www.gstatic.com" '
              'crossorigin> to <head> in web/index.html.',
        ),
      );
    }

    if (_defaultFlutterDescription.hasMatch(indexHtml)) {
      findings.add(
        const AuditFinding(
          id: .defaultTemplateMetadata,
          severity: .info,
          owner: .app,
          title: 'Default Flutter template description in index.html',
          detail:
              'Landing HTML still contains the default template '
              'meta description "A new Flutter project.".',
          remediation:
              'Update <meta name="description"> (and web/manifest.json) with '
              'an app-specific description.',
        ),
      );
    }
  }

  static void _recordViewportMetaFinding(
    String indexHtml,
    List<AuditFinding> findings,
  ) {
    final viewportMatch = _viewportMetaTag.firstMatch(indexHtml);
    if (viewportMatch == null) {
      findings.add(
        const AuditFinding(
          id: .viewportZoomRestriction,
          severity: .info,
          owner: .app,
          title: 'Missing static <meta name="viewport"> in index.html',
          detail:
              'Without a static viewport meta tag, Flutter Web dynamically '
              'injects meta[name="viewport"][flt-viewport] with '
              'user-scalable=no, blocking pinch-zoom (WCAG 1.4.4).',
          remediation:
              'Add <meta name="viewport" content="width=device-width, '
              'initial-scale=1.0"> in web/index.html.',
        ),
      );
      return;
    }
    if (_viewportZoomBlocked.hasMatch(viewportMatch.group(0)!)) {
      findings.add(
        const AuditFinding(
          id: .viewportZoomRestriction,
          severity: .warn,
          owner: .app,
          title: 'Viewport meta disables pinch-zoom (WCAG 1.4.4)',
          detail:
              'Static <meta name="viewport"> sets user-scalable=no or '
              'maximum-scale=1, preventing low-vision zoom.',
          remediation:
              'Remove user-scalable=no and maximum-scale=1 from <meta '
              'name="viewport"> in web/index.html.',
        ),
      );
    }
  }

  static bool _hasCompressedEncoding(String? encoding) {
    if (encoding == null) return false;
    final lower = encoding.toLowerCase();
    return lower.contains('br') ||
        lower.contains('gzip') ||
        lower.contains('zstd');
  }

  Future<FetchedResponse?> _loadOptionalArtifact({
    required Uri baseUri,
    required String? relPath,
    required Map<Uri, FetchedResponse> cache,
  }) async {
    if (relPath == null || relPath.isEmpty) return null;
    final uri = baseUri.resolve(relPath);
    final cached = cache[uri];
    if (cached != null) return cached;
    try {
      final fetched = await _fetcher.fetchDecoded(uri);
      cache[uri] = fetched;
      return fetched.statusCode == 200 ? fetched : null;
    } on Exception {
      return null;
    }
  }

  Future<List<PayloadSizeEntry>> _measurePayloadSizes({
    required Uri baseUri,
    required ParsedBuildConfig parsed,
    required FetchedResponse? wasmResp,
    required FetchedResponse? mjsResp,
    required FetchedResponse? jsResp,
    required HostPlatform detectedPlatform,
    required List<AuditFinding> findings,
  }) async {
    final entries = <PayloadSizeEntry>[];

    final wasmEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.mainWasmPath,
      kind: 'wasm',
      fetched: wasmResp,
    );
    if (wasmEntry != null) {
      entries.add(wasmEntry);
      _recordWasmSizeFindings(wasmEntry, parsed.summary, findings);
    }

    final mjsEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.jsSupportRuntimePath,
      kind: 'mjs',
      fetched: mjsResp,
    );
    if (mjsEntry != null) entries.add(mjsEntry);

    final jsEntry = await _measureArtifact(
      baseUri: baseUri,
      relPath: parsed.mainJsPath,
      kind: 'js',
      fetched: jsResp,
    );
    if (jsEntry != null) {
      entries.add(jsEntry);
      _recordJsSizeFindings(jsEntry, parsed.summary, findings);
    }

    final localRuntimes = <PayloadSizeEntry>[];
    final checkUncompressed = !parsed.summary.usesGstaticCanvasKitCdn;
    for (final runtime in const <String>[
      'canvaskit/skwasm.wasm',
      'canvaskit/canvaskit.wasm',
      'canvaskit/chromium/canvaskit.wasm',
    ]) {
      final runtimeEntry = await _measureSelfHostedRuntime(
        baseUri,
        runtime,
        checkUncompressed: checkUncompressed,
        findings: findings,
      );
      if (runtimeEntry != null) {
        entries.add(runtimeEntry);
        localRuntimes.add(runtimeEntry);
      }
    }

    _recordUnusedLocalCanvasKitFinding(
      localRuntimes: localRuntimes,
      config: parsed.summary,
      detectedPlatform: detectedPlatform,
      findings: findings,
    );

    return entries;
  }

  static void _recordUnusedLocalCanvasKitFinding({
    required List<PayloadSizeEntry> localRuntimes,
    required BuildConfigSummary config,
    required HostPlatform detectedPlatform,
    required List<AuditFinding> findings,
  }) {
    if (localRuntimes.isEmpty || !config.usesGstaticCanvasKitCdn) return;
    final paths = localRuntimes.map((PayloadSizeEntry e) => e.path).join(', ');
    var totalDecoded = 0;
    var totalWire = 0;
    for (final entry in localRuntimes) {
      totalDecoded += entry.decodedBytes ?? 0;
      totalWire += entry.brotliWireBytes ?? entry.gzipWireBytes ?? 0;
    }
    final sizeSummary = totalDecoded > 0
        ? '$totalDecoded bytes decoded on origin'
        : '$totalWire wire bytes on origin';
    final isGzipOnlyHost =
        detectedPlatform == .githubPages ||
        localRuntimes.every((PayloadSizeEntry e) => e.brotliWireBytes == null);
    findings.add(
      AuditFinding(
        id: .unusedLocalCanvasKit,
        severity: .info,
        owner: .app,
        title:
            'Unused local canvaskit/ artifacts deployed alongside CDN runtime',
        detail:
            'Local $paths ($sizeSummary) exist '
            'unused because useLocalCanvasKit is not enabled and Flutter '
            'loads CanvasKit/Skwasm from gstatic.com.',
        remediation: isGzipOnlyHost
            ? 'Remove unused local canvaskit/ files from the deployed bundle '
                  '(gstatic.com already serves smaller Brotli-compressed '
                  'engine binaries).'
            : 'Remove unused local canvaskit/ files from the deployed bundle, '
                  'or set useLocalCanvasKit: true to self-host.',
      ),
    );
  }

  Future<PayloadSizeEntry?> _measureArtifact({
    required Uri baseUri,
    required String? relPath,
    required String kind,
    required FetchedResponse? fetched,
  }) async {
    if (relPath == null || fetched == null || fetched.statusCode != 200) {
      return null;
    }
    WireSizeMeasurement? brotli;
    try {
      brotli = await _fetcher.measureBrotliWireBytes(baseUri.resolve(relPath));
    } on Exception {
      brotli = null;
    }
    final hasBr =
        brotli?.statusCode == 200 &&
        _hasCompressedEncoding(brotli?.contentEncoding);
    return PayloadSizeEntry(
      path: relPath,
      kind: kind,
      decodedBytes: fetched.bodyBytes.length,
      gzipWireBytes: _hasCompressedEncoding(fetched.contentEncoding)
          ? fetched.wireBytes
          : null,
      brotliWireBytes: hasBr ? brotli!.wireBytes : null,
      brotliEncoding: hasBr ? brotli!.contentEncoding : null,
    );
  }

  Future<PayloadSizeEntry?> _measureSelfHostedRuntime(
    Uri baseUri,
    String relPath, {
    required bool checkUncompressed,
    required List<AuditFinding> findings,
  }) async {
    final uri = baseUri.resolve(relPath);
    try {
      final headResp = await _fetcher.head(uri);
      final headFallback = _isHeadUnsupported(headResp.statusCode);
      if (!headFallback &&
          !_isReachableNonHtml(headResp.statusCode, headResp.contentType)) {
        return null;
      }
      final wire = await _fetcher.measureWireBytes(uri);
      if (headFallback &&
          !_isReachableNonHtml(wire.statusCode, wire.contentType)) {
        return null;
      }
      return _buildRuntimeSizeEntry(
        relPath,
        headFallback ? null : headResp,
        wire,
        checkUncompressed: checkUncompressed,
        findings: findings,
      );
    } on Exception {
      return null;
    }
  }

  static PayloadSizeEntry _buildRuntimeSizeEntry(
    String relPath,
    HeadResponse? headResp,
    WireSizeMeasurement wire, {
    required bool checkUncompressed,
    required List<AuditFinding> findings,
  }) {
    final headIsIdentity =
        headResp != null && !_hasCompressedEncoding(headResp.contentEncoding);
    final wireOk = wire.statusCode == 200;
    final encoding = _normalizeWireEncoding(wire.contentEncoding);
    final isCompressed = encoding != 'identity';
    final decodedBytes = _resolveDecodedRuntimeBytes(
      headResp: headResp,
      headIsIdentity: headIsIdentity,
      wire: wire,
      wireOk: wireOk,
      isCompressed: isCompressed,
    );

    if (checkUncompressed && wireOk && !isCompressed && wire.wireBytes > 1024) {
      findings.add(
        AuditFinding(
          id: .uncompressedSelfHostedEngine,
          severity: .warn,
          owner: .app,
          title: 'Uncompressed self-hosted engine Wasm ($relPath)',
          detail:
              '$relPath (${wire.wireBytes} bytes) served without Brotli or '
              'Gzip Content-Encoding.',
          remediation:
              'Enable Brotli/Gzip compression for application/wasm responses '
              'on the CDN or origin.',
          impactBytes: wire.wireBytes,
        ),
      );
    }

    final isGzip = encoding == 'gzip';
    final isBrOrZstd = encoding == 'br' || encoding == 'zstd';
    return PayloadSizeEntry(
      path: relPath,
      kind: 'engine_wasm',
      decodedBytes: decodedBytes,
      gzipWireBytes: wireOk && isGzip ? wire.wireBytes : null,
      brotliWireBytes: wireOk && isBrOrZstd ? wire.wireBytes : null,
      brotliEncoding: wireOk && isBrOrZstd ? wire.contentEncoding : null,
    );
  }

  static int? _resolveDecodedRuntimeBytes({
    required HeadResponse? headResp,
    required bool headIsIdentity,
    required WireSizeMeasurement wire,
    required bool wireOk,
    required bool isCompressed,
  }) {
    if (headIsIdentity && headResp?.contentLengthHeader != null) {
      return headResp!.contentLengthHeader;
    }
    return wireOk && !isCompressed ? wire.wireBytes : null;
  }

  static String _normalizeWireEncoding(String? encoding) {
    if (encoding == null || encoding.trim().isEmpty) return 'identity';
    final lower = encoding.toLowerCase();
    if (lower.contains('br')) return 'br';
    if (lower.contains('zstd')) return 'zstd';
    if (lower.contains('gzip')) return 'gzip';
    return 'identity';
  }

  static void _recordWasmSizeFindings(
    PayloadSizeEntry wasmEntry,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final wireBytes = wasmEntry.brotliWireBytes ?? wasmEntry.gzipWireBytes;
    final wireLabel = wasmEntry.brotliWireBytes != null ? 'Brotli' : 'Gzip';
    if (wireBytes != null && wireBytes > _largeEntrypointWireBytes) {
      final mib = (wireBytes / (1024 * 1024)).toStringAsFixed(2);
      findings.add(
        AuditFinding(
          id: .largeMainWasmPayload,
          severity: .warn,
          owner: .app,
          title: 'Large main Wasm payload ($mib MiB $wireLabel)',
          detail:
              '${wasmEntry.path} transfers $wireBytes bytes over $wireLabel '
              '(${wasmEntry.decodedBytes ?? 0} bytes decoded)'
              '${config.deferredWasmSplitDetected ? '' : ' with no deferred '
                        '.part.wasm splits detected'}.',
          remediation:
              'Profile with Dart DevTools App Size and split heavy routes or '
              'data tables via deferred imports.',
          impactBytes: wireBytes,
        ),
      );
    }
  }

  static void _recordJsSizeFindings(
    PayloadSizeEntry jsEntry,
    BuildConfigSummary config,
    List<AuditFinding> findings,
  ) {
    final wireBytes = jsEntry.brotliWireBytes ?? jsEntry.gzipWireBytes;
    final wireLabel = jsEntry.brotliWireBytes != null ? 'Brotli' : 'Gzip';
    if (wireBytes != null && wireBytes > _largeEntrypointWireBytes) {
      final mib = (wireBytes / (1024 * 1024)).toStringAsFixed(2);
      final fallbackNote = config.hasDart2Wasm
          ? ' (JS fallback alongside Wasm target)'
          : '';
      findings.add(
        AuditFinding(
          id: .largeMainJsPayload,
          severity: .warn,
          owner: .app,
          title: 'Large main JS payload ($mib MiB $wireLabel)',
          detail:
              '${jsEntry.path} transfers $wireBytes bytes over $wireLabel '
              '(${jsEntry.decodedBytes ?? 0} bytes decoded)$fallbackNote.',
          remediation:
              'Profile with Dart DevTools App Size, defer heavy routes or '
              'dependencies via deferred imports, and exclude dev/test '
              'packages from release builds.',
          impactBytes: wireBytes,
        ),
      );
    }
  }

  static WasmInspectionResult? _inspectWasm(
    Uint8List? wasmBytes,
    List<AuditFinding> findings,
  ) {
    if (wasmBytes == null || wasmBytes.isEmpty) return null;
    final result = WasmInspector.inspect(wasmBytes);
    if (!result.valid) {
      findings.add(
        AuditFinding(
          id: .invalidWasmBinary,
          severity: .fail,
          owner: .app,
          title: 'Invalid WebAssembly binary',
          detail:
              result.error ?? 'main Wasm artifact failed binary validation.',
          remediation:
              'Ensure the host serves the raw compiled .wasm binary rather '
              'than an HTML fallback or corrupted response.',
        ),
      );
      return result;
    }

    _recordWasmFeatureFindings(result, findings);
    _recordWasmBloatFindings(result.stringBloat, findings);
    return result;
  }

  static void _recordWasmFeatureFindings(
    WasmInspectionResult result,
    List<AuditFinding> findings,
  ) {
    if (result.unstrippedNameSectionBytes > 0) {
      findings.add(
        AuditFinding(
          id: .unstrippedWasmNameSection,
          severity: .warn,
          owner: .app,
          title: 'Unstripped Wasm Custom(name) debug section',
          detail:
              'Custom(name) section adds ${result.unstrippedNameSectionBytes} '
              'bytes to the production Wasm binary.',
          remediation:
              'Remove --no-strip-wasm from production builds so wasm-opt '
              'strips debug symbol names.',
          impactBytes: result.unstrippedNameSectionBytes,
        ),
      );
    }
    if (!result.usesJsStringBuiltins) {
      findings.add(
        const AuditFinding(
          id: .missingJsStringBuiltins,
          severity: .info,
          owner: .platform,
          title: 'wasm:js-string builtins not detected',
          detail:
              'Binary does not import wasm:js-string builtins; string interop '
              'falls back to JS trampoline calls on older toolchains.',
        ),
      );
    }
    if (result.usesJsTagExceptionHandling) {
      findings.add(
        const AuditFinding(
          id: .wasmJsTagExceptions,
          severity: .info,
          owner: .platform,
          title: 'Wasm JS Tag exception handling active',
          detail:
              'Binary imports a WebAssembly Tag (0x04) for JS exception '
              'handling interop.',
        ),
      );
    }
  }

  static void _recordWasmBloatFindings(
    WasmStringBloatSummary bloat,
    List<AuditFinding> findings,
  ) {
    if (bloat.embeddedTtfCount > 0) {
      findings.add(
        AuditFinding(
          id: .embeddedWasmFonts,
          severity: .warn,
          owner: .app,
          title: 'Base64-embedded TTF/OTF font(s) inside Wasm',
          detail:
              'Detected ${bloat.embeddedTtfCount} embedded font blob(s) inside '
              'Wasm (${bloat.base64BlobBytes} base64 bytes across '
              '${bloat.base64BlobCount} blob(s)).',
          remediation:
              'Move embedded fonts out of Dart source into pubspec assets so '
              'they load lazily instead of bloating main.dart.wasm.',
          impactBytes: bloat.base64BlobBytes,
        ),
      );
    } else if (bloat.base64BlobCount > 0) {
      findings.add(
        AuditFinding(
          id: .embeddedWasmBase64Blobs,
          severity: .warn,
          owner: .app,
          title: 'Large base64 blob(s) embedded inside Wasm',
          detail:
              'Found ${bloat.base64BlobCount} base64 string(s) totaling '
              '${bloat.base64BlobBytes} bytes.',
          remediation:
              'Move large inline base64 assets into static files under '
              'assets/.',
          impactBytes: bloat.base64BlobBytes,
        ),
      );
    }

    if (bloat.svgPathCount > 0 && bloat.svgPathBytes >= _svgInfoBytes) {
      findings.add(
        AuditFinding(
          id: .embeddedWasmSvgPaths,
          severity: bloat.svgPathBytes >= _svgWarnBytes ? .warn : .info,
          owner: .app,
          title: 'Inline SVG path data inside Wasm',
          detail:
              'Found ${bloat.svgPathCount} SVG path string(s) totaling '
              '${bloat.svgPathBytes} bytes.',
          remediation:
              'Precompile large SVGs with vector_graphics_compiler into binary '
              'assets.',
          impactBytes: bloat.svgPathBytes,
        ),
      );
    }

    if (bloat.grammarClusterCount > 0) {
      findings.add(
        AuditFinding(
          id: .embeddedWasmSyntaxGrammar,
          severity: .warn,
          owner: .app,
          title: 'Eager syntax-highlighter or grammar cluster in Wasm',
          detail:
              'Detected ${bloat.grammarClusterCount} grammar/highlighter '
              'cluster(s) eagerly linked into the main Wasm module.',
          remediation:
              'Load only required language grammars or defer highlighter '
              'registration until needed.',
        ),
      );
    }

    if (bloat.platformTableBytes > 0) {
      findings.add(
        AuditFinding(
          id: .engineWasmUnicodeTables,
          severity: .info,
          owner: .platform,
          title: 'Flutter Web engine Unicode/font-fallback tables in Wasm',
          detail:
              '${bloat.platformTableCount} Flutter Web engine lookup table(s) '
              'consume ${bloat.platformTableBytes} bytes inside '
              'importedStringConstants (${bloat.importedStringBytes} bytes '
              'total across ${bloat.importedStringCount} strings).',
          impactBytes: bloat.platformTableBytes,
        ),
      );
    }

    if (bloat.appImportedStringBytes >= _largeImportedStringsBytes) {
      findings.add(
        AuditFinding(
          id: .largeAppWasmStrings,
          severity: .info,
          owner: .app,
          title: 'Large app importedStringConstants footprint',
          detail:
              '${bloat.appImportedStringBytes} app string constant bytes '
              '(${bloat.importedStringCount} total imported strings, '
              'excluding ${bloat.platformTableBytes} engine table bytes).',
          remediation:
              'Externalize static JSON, localization tables, or embedded text '
              'bundles into fetched assets.',
          impactBytes: bloat.appImportedStringBytes,
        ),
      );
    }
  }

  Future<FontAuditSummary?> _auditFonts({
    required Uri baseUri,
    required String fontManifestPath,
    required Map<Uri, FetchedResponse> cache,
    required int embeddedTtfCount,
    required List<AuditFinding> findings,
  }) async {
    final resp = await _loadOptionalArtifact(
      baseUri: baseUri,
      relPath: fontManifestPath,
      cache: cache,
    );
    if (resp == null || _isHtmlContentType(resp.headers['content-type'])) {
      return null;
    }

    final parsed = _parseFontManifest(resp.body);
    if (parsed == null) return null;

    var probed = 0;
    var totalWireBytes = 0;
    var uncompressedBytes = 0;
    final encodings = <String>{};
    final uncompressedAssets = <String>[];
    for (final asset in parsed.assets.take(_maxProbedFonts)) {
      final measured = await _measureFontAssetBytes(baseUri, asset);
      if (measured == null) continue;
      probed++;
      totalWireBytes += measured.wireBytes;
      encodings.add(measured.encoding);
      if (_isUncompressedCompressibleFont(asset, measured.encoding)) {
        uncompressedAssets.add(asset);
        uncompressedBytes += measured.wireBytes;
      }
    }
    final wireEncoding = _summarizeFontEncodings(encodings);

    final summary = FontAuditSummary(
      manifestPath: fontManifestPath,
      familyCount: parsed.familyCount,
      fontAssetCount: parsed.assets.length,
      probedFontCount: probed,
      totalWireBytes: totalWireBytes,
      wireEncoding: wireEncoding,
      embeddedTtfCount: embeddedTtfCount,
      sampleAssets: parsed.assets.take(6).toList(),
    );

    if (parsed.assets.length > 6 || totalWireBytes > _largeFontTotalBytes) {
      findings.add(
        AuditFinding(
          id: .heavyEagerFontManifest,
          severity: .warn,
          owner: .app,
          title: 'Heavy eager FontManifest.json footprint',
          detail:
              '${parsed.familyCount} families / ${parsed.assets.length} font '
              'assets ($totalWireBytes $wireEncoding wire bytes across $probed '
              'probed'
              '${embeddedTtfCount > 0 ? '; plus $embeddedTtfCount embedded '
                        'TTF/OTF in Wasm' : ''}).',
          remediation:
              'Subset fonts (pyftsubset / Material tree-shaking) and prune '
              'unused weights from pubspec.yaml.',
          impactBytes: totalWireBytes > 0 ? totalWireBytes : null,
        ),
      );
    }
    _recordUncompressedFontFinding(
      uncompressedAssets: uncompressedAssets,
      uncompressedBytes: uncompressedBytes,
      probedFontCount: probed,
      findings: findings,
    );
    return summary;
  }

  static bool _isUncompressedCompressibleFont(
    String assetPath,
    String encoding,
  ) {
    if (encoding != 'identity') {
      return false;
    }
    final normalizedPath = stripQueryAndFragment(assetPath).toLowerCase();
    return !normalizedPath.endsWith('.woff2') &&
        !normalizedPath.endsWith('.woff');
  }

  static void _recordUncompressedFontFinding({
    required List<String> uncompressedAssets,
    required int uncompressedBytes,
    required int probedFontCount,
    required List<AuditFinding> findings,
  }) {
    if (uncompressedAssets.isEmpty ||
        uncompressedBytes <= _minCompressedFontBytes) {
      return;
    }
    final samples = uncompressedAssets.take(4).join(', ');
    final extra = uncompressedAssets.length > 4
        ? ', and ${uncompressedAssets.length - 4} more'
        : '';
    findings.add(
      AuditFinding(
        id: .uncompressedFonts,
        severity: .warn,
        owner: .app,
        title: 'Uncompressed font asset(s) served without compression',
        detail:
            '${uncompressedAssets.length} of $probedFontCount probed font '
            'asset(s) ($uncompressedBytes bytes) served with identity '
            'encoding: $samples$extra.',
        remediation:
            'Enable Brotli or Gzip compression for font/ttf and font/otf '
            'responses on the CDN or origin, or convert fonts to WOFF2.',
        impactBytes: uncompressedBytes,
      ),
    );
  }

  static String _summarizeFontEncodings(Set<String> encodings) =>
      switch (encodings.length) {
        0 => 'none',
        1 => encodings.first,
        _ => 'mixed',
      };

  static ({int familyCount, List<String> assets})? _parseFontManifest(
    String body,
  ) {
    final Object? decoded;
    try {
      decoded = jsonDecode(body);
    } on FormatException {
      return null;
    }
    if (decoded is! List<Object?>) return null;

    final assets = <String>{};
    var families = 0;
    for (final item in decoded.whereType<Map<String, Object?>>()) {
      families++;
      _collectFamilyAssets(item['fonts'], assets);
    }
    return (familyCount: families, assets: assets.toList());
  }

  static void _collectFamilyAssets(Object? rawFonts, Set<String> into) {
    if (rawFonts is! List<Object?>) return;
    for (final font in rawFonts.whereType<Map<String, Object?>>()) {
      final asset = font['asset'];
      if (asset is String && asset.trim().isNotEmpty) {
        into.add(asset.trim());
      }
    }
  }

  Future<({int wireBytes, String encoding})?> _measureFontAssetBytes(
    Uri baseUri,
    String assetPath,
  ) async {
    final candidates = <String>[
      'assets/$assetPath',
      if (!assetPath.startsWith('assets/')) assetPath,
    ];
    for (final rel in candidates) {
      try {
        final measurement = await _fetcher.measureWireBytes(
          baseUri.resolve(rel),
        );
        if (measurement.statusCode == 200 &&
            !_isHtmlContentType(measurement.contentType)) {
          return (
            wireBytes: measurement.wireBytes,
            encoding: _normalizeWireEncoding(measurement.contentEncoding),
          );
        }
      } on Exception {
        // Try fallback path or skip on network error.
      }
    }
    return null;
  }

  Future<List<SourceMapProbe>> _probeSourceMaps({
    required Uri baseUri,
    required ParsedBuildConfig parsed,
    required WasmInspectionResult? wasmInspection,
    required String bootstrapBody,
    required FetchedResponse? mjsResp,
    required FetchedResponse? jsResp,
    required List<AuditFinding> findings,
  }) async {
    final candidates = <_SourceMapCandidate>[];
    final wasmMap = wasmInspection?.sourceMappingUrl;
    if (wasmMap != null && parsed.mainWasmPath != null) {
      candidates.add((
        artifactPath: parsed.mainWasmPath!,
        rawUrl: wasmMap,
        speculative: false,
      ));
    }
    _addJsSourceMapCandidate(parsed.jsSupportRuntimePath, mjsResp, candidates);
    _addJsSourceMapCandidate(parsed.mainJsPath, jsResp, candidates);
    _addBodySourceMapCandidate(
      'flutter_bootstrap.js',
      bootstrapBody,
      candidates,
    );
    _addSpeculativeSourceMapCandidate(parsed.mainWasmPath, candidates);
    _addSpeculativeSourceMapCandidate(parsed.mainJsPath, candidates);

    final probes = <SourceMapProbe>[];
    final seenResolved = <String>{};
    for (final candidate in candidates) {
      if (candidate.rawUrl.startsWith('data:')) continue;
      final resolvedUri = _tryResolveSourceMapUri(
        baseUri,
        candidate.artifactPath,
        candidate.rawUrl,
      );
      if (resolvedUri == null || !seenResolved.add(resolvedUri.toString())) {
        continue;
      }
      final probe = await _headSourceMap(candidate, resolvedUri);
      if (probe != null) {
        probes.add(probe);
      }
    }
    _recordReachableSourceMapFindings(
      probes.where((SourceMapProbe p) => p.reachable).toList(),
      findings,
    );
    return probes;
  }

  static Uri? _tryResolveSourceMapUri(
    Uri baseUri,
    String artifactPath,
    String rawUrl,
  ) {
    try {
      return baseUri.resolve(artifactPath).resolve(rawUrl);
    } on FormatException {
      return null;
    }
  }

  static void _recordReachableSourceMapFindings(
    List<SourceMapProbe> reachable,
    List<AuditFinding> findings,
  ) {
    if (reachable.isEmpty) return;
    if (reachable.length == 1) {
      final probe = reachable.single;
      final sizeNote = probe.contentLengthBytes != null
          ? ' (${probe.contentLengthBytes} bytes)'
          : '';
      final leakNote = probe.leaksLocalPaths
          ? ' Leaks local workstation paths (${probe.leakedPathPrefix}...).'
          : '';
      findings.add(
        AuditFinding(
          id: .publicSourceMaps,
          severity: .warn,
          owner: .app,
          title: 'Publicly reachable source map for ${probe.artifactPath}',
          detail:
              '${probe.resolvedUrl} returned HTTP '
              '${probe.statusCode}$sizeNote.$leakNote',
          remediation:
              'Remove .map files from public hosting or restrict access to '
              'internal symbolication tooling.',
        ),
      );
      return;
    }

    final summary = reachable.map(_formatSourceMapItem).join(', ');
    findings.add(
      AuditFinding(
        id: .publicSourceMaps,
        severity: .warn,
        owner: .app,
        title: 'Publicly reachable source maps (${reachable.length} files)',
        detail: 'Publicly reachable source maps: $summary.',
        remediation:
            'Remove .map files from public hosting or restrict access to '
            'internal symbolication tooling.',
      ),
    );
  }

  static String _formatSourceMapItem(SourceMapProbe probe) {
    final size = probe.contentLengthBytes != null
        ? ' (${probe.contentLengthBytes} bytes)'
        : '';
    final leak = probe.leaksLocalPaths
        ? ' [leaks ${probe.leakedPathPrefix}...]'
        : '';
    return '${probe.sourceMappingUrl}$size$leak';
  }

  static void _addJsSourceMapCandidate(
    String? relPath,
    FetchedResponse? resp,
    List<_SourceMapCandidate> into,
  ) {
    if (relPath == null || resp == null || resp.statusCode != 200) return;
    _addBodySourceMapCandidate(relPath, resp.body, into);
  }

  static void _addBodySourceMapCandidate(
    String relPath,
    String body,
    List<_SourceMapCandidate> into,
  ) {
    if (body.isEmpty) return;
    final tailStart = body.length > 65536 ? body.length - 16384 : 0;
    final tail = body.substring(tailStart);
    final matches = _jsSourceMapComment.allMatches(tail).toList();
    if (matches.isEmpty) return;
    final url = matches.last.group(1)?.trim();
    if (url != null && url.isNotEmpty) {
      into.add((artifactPath: relPath, rawUrl: url, speculative: false));
    }
  }

  static void _addSpeculativeSourceMapCandidate(
    String? artifactPath,
    List<_SourceMapCandidate> into,
  ) {
    if (artifactPath == null ||
        into.any((_SourceMapCandidate c) => c.artifactPath == artifactPath)) {
      return;
    }
    final path = Uri.tryParse(artifactPath)?.path;
    if (path == null || path.isEmpty || path.endsWith('/')) return;
    final slashIndex = path.lastIndexOf('/');
    final fileName = slashIndex == -1 ? path : path.substring(slashIndex + 1);
    if (fileName.endsWith('.map')) return;
    into.add((
      artifactPath: artifactPath,
      rawUrl: '$fileName.map',
      speculative: true,
    ));
  }

  Future<SourceMapProbe?> _headSourceMap(
    _SourceMapCandidate candidate,
    Uri resolvedUri,
  ) async {
    final (:artifactPath, :rawUrl, :speculative) = candidate;
    try {
      final headResp = await _fetcher.head(resolvedUri);
      if (_isHeadUnsupported(headResp.statusCode)) {
        return await _probeSourceMapViaPrefix(
          candidate,
          resolvedUri,
          headStatusCode: headResp.statusCode,
        );
      }
      final headReachable = _isReachableNonHtml(
        headResp.statusCode,
        headResp.contentType,
      );
      final prefix = headReachable
          ? await _fetchSourceMapPrefix(resolvedUri)
          : null;
      final prefixBody = prefix != null && _isPrefixSuccess(prefix.statusCode)
          ? prefix.body
          : null;
      final reachable = speculative
          ? prefixBody != null && _looksLikeSourceMapPrefix(prefixBody)
          : headReachable;
      if (speculative && !reachable) return null;
      final leakedPrefix = prefixBody != null
          ? _localPathLeakPattern.firstMatch(prefixBody)?.group(0)
          : null;
      return SourceMapProbe(
        artifactPath: artifactPath,
        sourceMappingUrl: rawUrl,
        resolvedUrl: resolvedUri.toString(),
        reachable: reachable,
        statusCode: headResp.statusCode,
        contentLengthBytes: headResp.contentLengthHeader,
        leaksLocalPaths: leakedPrefix != null,
        leakedPathPrefix: leakedPrefix,
      );
    } on Exception {
      return speculative
          ? null
          : SourceMapProbe(
              artifactPath: artifactPath,
              sourceMappingUrl: rawUrl,
              resolvedUrl: resolvedUri.toString(),
              reachable: false,
            );
    }
  }

  Future<SourceMapProbe?> _probeSourceMapViaPrefix(
    _SourceMapCandidate candidate,
    Uri resolvedUri, {
    required int headStatusCode,
  }) async {
    final (:artifactPath, :rawUrl, :speculative) = candidate;
    final prefix = await _fetchSourceMapPrefix(resolvedUri);
    if (prefix == null) {
      return speculative
          ? null
          : SourceMapProbe(
              artifactPath: artifactPath,
              sourceMappingUrl: rawUrl,
              resolvedUrl: resolvedUri.toString(),
              reachable: false,
              statusCode: headStatusCode,
            );
    }
    final reachable =
        _isPrefixSuccess(prefix.statusCode) &&
        !_isHtmlContentType(prefix.headers['content-type']) &&
        _looksLikeSourceMapPrefix(prefix.body);
    if (speculative && !reachable) return null;
    final leakedPrefix = reachable
        ? _localPathLeakPattern.firstMatch(prefix.body)?.group(0)
        : null;
    return SourceMapProbe(
      artifactPath: artifactPath,
      sourceMappingUrl: rawUrl,
      resolvedUrl: resolvedUri.toString(),
      reachable: reachable,
      statusCode: prefix.statusCode,
      contentLengthBytes: _resolvePrefixContentLength(prefix),
      leaksLocalPaths: leakedPrefix != null,
      leakedPathPrefix: leakedPrefix,
    );
  }

  Future<FetchedResponse?> _fetchSourceMapPrefix(Uri resolvedUri) async {
    try {
      return await _fetcher.fetchPrefix(resolvedUri);
    } on Exception {
      return null;
    }
  }

  static int? _resolvePrefixContentLength(FetchedResponse prefix) {
    if (prefix.statusCode == 200) return prefix.contentLengthHeader;
    if (prefix.statusCode != 206) return null;
    final range = prefix.headers['content-range'];
    if (range == null) return null;
    final match = _contentRangeTotalPattern.firstMatch(range);
    return match == null ? null : int.tryParse(match.group(1)!);
  }

  static bool _isHeadUnsupported(int statusCode) =>
      statusCode == 405 || statusCode == 501;

  static bool _isPrefixSuccess(int statusCode) =>
      statusCode == 200 || statusCode == 206;

  static bool _isReachableNonHtml(int statusCode, String? contentType) =>
      statusCode == 200 && !_isHtmlContentType(contentType);

  static bool _looksLikeSourceMapPrefix(String prefix) {
    final trimmed = prefix
        .trimLeft()
        .replaceFirst(_xssiPrefixPattern, '')
        .trimLeft();
    return trimmed.startsWith('{') &&
        _sourceMapVersion3Pattern.hasMatch(trimmed) &&
        _sourceMapBodyKeyPattern.hasMatch(trimmed);
  }

  static bool _isHtmlContentType(String? contentType) {
    if (contentType == null) return false;
    final lower = contentType.toLowerCase();
    return lower.contains('text/html') ||
        lower.contains('application/xhtml+xml');
  }
}
