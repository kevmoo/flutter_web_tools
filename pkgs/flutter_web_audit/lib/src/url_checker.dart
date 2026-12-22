import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;

import 'findings.dart';
import 'wrapper_detector.dart';

final RegExp _hashedFilenamePattern = RegExp(r'\.[0-9a-f]{8,64}\.');
final RegExp _flutterBuildHashedDirPattern = RegExp(
  r'(?:^|/)flutter_build/[0-9a-f]{8,64}/[^/]+',
);
final RegExp _flutterBuildHashedRelativePattern = RegExp(
  r'^flutter_build/[0-9a-f]{8,64}/[^/]+(?:/[^/]+)*$',
);

/// Whether [path] (ignoring query/fragment) carries a content hash, either in
/// its filename (legacy `main.dart.<hash>.js`, hashed `assets/`) or inside a
/// Design B `flutter_build/<hash>/` directory.
bool isContentHashedPath(String path) {
  final clean = stripQueryAndFragment(path);
  return _hashedFilenamePattern.hasMatch(clean) ||
      _flutterBuildHashedDirPattern.hasMatch(clean);
}

/// Strips any `?query` or `#fragment` suffix from [path] for filename checks.
String stripQueryAndFragment(String path) {
  final queryIdx = path.indexOf('?');
  final hashIdx = path.indexOf('#');
  final cut = switch ((queryIdx, hashIdx)) {
    (-1, -1) => path.length,
    (-1, final h) => h,
    (final q, -1) => q,
    (final q, final h) => q < h ? q : h,
  };
  return path.substring(0, cut);
}

enum Severity {
  ok,
  warn,
  fail;

  static const Severity error = .fail;
}

enum HostPlatform { auto, firebase, githubPages, generic }

/// Detects a known static hosting platform from HTTP response [headers] and an
/// optional target [uri].
HostPlatform detectHostPlatform(Map<String, String> headers, {Uri? uri}) {
  final vary = (_lookupHeader(headers, 'vary') ?? '').toLowerCase();
  if (vary.contains('x-fh-requested-host')) {
    return .firebase;
  }
  final server = (_lookupHeader(headers, 'server') ?? '').trim().toLowerCase();
  final hasGitHubHeader = _lookupHeader(headers, 'x-github-request-id') != null;
  final host = uri?.host.toLowerCase() ?? '';
  if (server == 'github.com' ||
      hasGitHubHeader ||
      host.endsWith('.github.io')) {
    return .githubPages;
  }
  return .generic;
}

String? _lookupHeader(Map<String, String> headers, String lowerName) {
  final direct = headers[lowerName];
  if (direct != null) return direct;
  for (final MapEntry(:key, :value) in headers.entries) {
    if (key.toLowerCase() == lowerName) return value;
  }
  return null;
}

final class const CheckFinding({
  required final FindingId ruleId,
  required final Severity severity,
  String? path,
  String? url,
  required final String message,
}) {
  final String path;

  this : path = path ?? url ?? '';

  String get url => path;

  @override
  String toString() =>
      '[${severity.name.toUpperCase()}] (${ruleId.code}) $path: $message';
}

/// Raw HTTP responses captured during [UrlChecker.analyze] so callers can reuse
/// fetched artifacts without issuing duplicate requests.
final class const UrlCheckArtifacts({
  required final Uri baseUri,
  final http.Response? indexResponse,
  final http.Response? bootstrapResponse,
  final Map<String, http.Response> assetResponses =
      const <String, http.Response>{},
  final Map<String, http.Response> missingProbeResponses =
      const <String, http.Response>{},
  final bool hasHashedAssets = false,
  final bool hasPrecacheManifest = false,
});

final class const CheckReport({
  required final HostPlatform detectedPlatform,
  required final List<CheckFinding> findings,
  final UrlCheckArtifacts? artifacts,
}) {
  bool get hasFailures => findings.any((CheckFinding f) => f.severity == .fail);

  bool get hasErrors => hasFailures;

  bool get hasWarnings => findings.any((CheckFinding f) => f.severity == .warn);
}

final class const CacheDirectives({
  final bool noCache = false,
  final bool noStore = false,
  final bool mustRevalidate = false,
  final bool proxyRevalidate = false,
  final bool publicDirective = false,
  final bool privateDirective = false,
  final bool immutable = false,
  final int? maxAge,
  final int? sMaxAge,
  final Map<String, String?> raw = const <String, String?>{},
}) {
  factory CacheDirectives.parse(String? header) {
    if (header == null || header.trim().isEmpty) {
      return const CacheDirectives();
    }
    final raw = <String, String?>{};
    for (final part in _splitCommaOutsideQuotes(header)) {
      final token = part.trim();
      if (token.isEmpty) continue;
      final eqIdx = token.indexOf('=');
      if (eqIdx == -1) {
        raw[token.toLowerCase()] = null;
      } else {
        final key = token.substring(0, eqIdx).trim().toLowerCase();
        var val = token.substring(eqIdx + 1).trim();
        if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) {
          val = val.substring(1, val.length - 1).replaceAll(r'\"', '"');
        }
        raw[key] = val;
      }
    }
    return CacheDirectives(
      noCache: raw.containsKey('no-cache'),
      noStore: raw.containsKey('no-store'),
      mustRevalidate: raw.containsKey('must-revalidate'),
      proxyRevalidate: raw.containsKey('proxy-revalidate'),
      publicDirective: raw.containsKey('public'),
      privateDirective: raw.containsKey('private'),
      immutable: raw.containsKey('immutable'),
      maxAge: int.tryParse(raw['max-age'] ?? ''),
      sMaxAge: int.tryParse(raw['s-maxage'] ?? ''),
      raw: raw,
    );
  }

  static List<String> _splitCommaOutsideQuotes(String input) {
    final parts = <String>[];
    final current = StringBuffer();
    var inQuotes = false;
    var escaped = false;
    for (var i = 0; i < input.length; i++) {
      final ch = input[i];
      if (escaped) {
        current.write(ch);
        escaped = false;
        continue;
      }
      if (ch == r'\') {
        current.write(ch);
        escaped = true;
        continue;
      }
      if (ch == '"') {
        inQuotes = !inQuotes;
        current.write(ch);
        continue;
      }
      if (ch == ',' && !inQuotes) {
        parts.add(current.toString());
        current.clear();
        continue;
      }
      current.write(ch);
    }
    parts.add(current.toString());
    return parts;
  }

  bool get isRevalidatingOrZero =>
      !immutable &&
      (maxAge == null || maxAge! <= 0) &&
      (sMaxAge == null || sMaxAge! <= 0) &&
      (noCache || noStore || (maxAge != null && maxAge! <= 0));

  bool get isSharedEdgeRevalidatingOrZero {
    final effectiveTtl = sMaxAge ?? maxAge;
    return !immutable &&
        (maxAge == null ||
            maxAge! <= 0 ||
            (sMaxAge != null && sMaxAge! <= 0)) &&
        (sMaxAge == null || sMaxAge! <= 0) &&
        (noCache || noStore || (effectiveTtl != null && effectiveTtl <= 0));
  }
}

final class const _AssetTarget({
  required final String label,
  required final String path,
  required final bool isHashed,
  required final bool isManifest,
});

final class _ArtifactCollector(final Uri baseUri) {
  http.Response? indexResponse;
  http.Response? bootstrapResponse;
  final Map<String, http.Response> assetResponses = <String, http.Response>{};
  final Map<String, http.Response> missingProbeResponses =
      <String, http.Response>{};
  bool hasHashedAssets = false;
  bool hasPrecacheManifest = false;

  void recordTarget(_AssetTarget target, http.Response resp) {
    assetResponses[target.path] = resp;
    if (target.isHashed) hasHashedAssets = true;
  }

  void recordPrecache(http.Response resp) {
    assetResponses['precache_manifest.json'] = resp;
    hasPrecacheManifest = true;
  }

  UrlCheckArtifacts build() => UrlCheckArtifacts(
    baseUri: baseUri,
    indexResponse: indexResponse,
    bootstrapResponse: bootstrapResponse,
    assetResponses: Map<String, http.Response>.unmodifiable(assetResponses),
    missingProbeResponses: Map<String, http.Response>.unmodifiable(
      missingProbeResponses,
    ),
    hasHashedAssets: hasHashedAssets,
    hasPrecacheManifest: hasPrecacheManifest,
  );
}

final class UrlChecker {
  UrlChecker(
    this.targetUrl, {
    http.Client? client,
    this.platform = .auto,
    this.minCompressionBytes = 1024,
    this.requireWasm = true,
    this.verbose = false,
  }) : _client = client ?? http.Client(),
       _ownsClient = client == null;

  final String targetUrl;
  final http.Client _client;
  final bool _ownsClient;
  final HostPlatform platform;
  final int minCompressionBytes;
  final bool requireWasm;
  final bool verbose;

  static final RegExp _hashedEntryFilenamePattern = RegExp(
    r'\.[0-9a-f]{8,64}(\.|$)',
  );
  static final RegExp _hexHashPattern = RegExp(r'^[0-9a-f]{8,64}$');
  static final RegExp _mainEntrypointPattern = RegExp(
    r'^(?:flutter_build/[0-9a-f]{8,64}/)?main\.dart(\.[0-9a-f]{8,64})?\.(js|wasm|mjs)$',
  );

  static Future<void> checkUrl(
    String targetUrl, {
    bool verbose = false,
    HostPlatform platform = .auto,
    bool requireWasm = true,
  }) async {
    final checker = UrlChecker(
      targetUrl,
      verbose: verbose,
      platform: platform,
      requireWasm: requireWasm,
    );
    final code = await checker.run();
    if (code != 0) {
      exit(code);
    }
  }

  Future<int> run() async {
    print('🔍 Inspecting deployed Flutter web app at: $targetUrl');
    final report = await analyze();
    print('🌐 Detected platform: ${report.detectedPlatform.name}');
    for (final finding in report.findings) {
      final icon = switch (finding.severity) {
        .ok => '✅ [PASS]',
        .warn => '⚠️ [WARN]',
        .fail => '❌ [FAIL]',
      };
      print(
        '$icon (${finding.ruleId.code}) ${finding.path}: ${finding.message}',
      );
    }
    print('\n----------------------------------------');
    if (!report.hasFailures) {
      print('✨ All caching header checks PASSED!');
      return 0;
    } else {
      print('❌ Some caching header checks FAILED. See report above.');
      return 1;
    }
  }

  Future<CheckReport> analyze() async {
    try {
      final baseUri = _normalizeBaseUri(targetUrl);
      final findings = <CheckFinding>[];
      final artifacts = _ArtifactCollector(baseUri);
      var detectedPlatform = platform == .auto
          ? HostPlatform.generic
          : platform;

      detectedPlatform = await _checkIndexAndConditional(
        baseUri: baseUri,
        currentPlatform: detectedPlatform,
        findings: findings,
        artifacts: artifacts,
      );

      detectedPlatform = await _checkBootstrapAndAssets(
        baseUri: baseUri,
        currentPlatform: detectedPlatform,
        findings: findings,
        artifacts: artifacts,
      );

      detectedPlatform = await _probeMissingHashedAssets(
        baseUri: baseUri,
        currentPlatform: detectedPlatform,
        findings: findings,
        artifacts: artifacts,
      );

      return CheckReport(
        detectedPlatform: detectedPlatform,
        findings: findings,
        artifacts: artifacts.build(),
      );
    } finally {
      if (_ownsClient) {
        _client.close();
      }
    }
  }

  static Uri _normalizeBaseUri(String rawUrl) {
    var normalized = rawUrl.trim();
    if (normalized.endsWith('/index.html')) {
      normalized = normalized.substring(
        0,
        normalized.length - 'index.html'.length,
      );
    } else if (!normalized.endsWith('/')) {
      normalized = '$normalized/';
    }
    return Uri.parse(normalized);
  }

  HostPlatform _detectPlatform(
    HostPlatform current,
    Map<String, String> headers,
  ) {
    if (platform != .auto) return platform;
    final detected = detectHostPlatform(headers, uri: Uri.tryParse(targetUrl));
    return detected == .generic ? current : detected;
  }

  static bool _isHtmlSpaFallback(http.Response resp) {
    if (resp.statusCode != 200) return false;
    final contentType = (resp.headers['content-type'] ?? '').toLowerCase();
    return contentType.contains('text/html') ||
        contentType.contains('application/xhtml+xml');
  }

  static void _recordSpaFallbackFinding({
    required String path,
    required http.Response resp,
    required List<CheckFinding> findings,
  }) {
    final contentType = (resp.headers['content-type'] ?? '').toLowerCase();
    final isWasm = stripQueryAndFragment(path).toLowerCase().endsWith('.wasm');
    final wasmDetail = isWasm
        ? ' Missing .wasm requests rewritten to HTML (0x3c21444f / <!DO) '
              'break WebAssembly.compileStreaming().'
        : '';
    findings.add(
      CheckFinding(
        ruleId: .spaRewritePoisoning,
        severity: .fail,
        path: path,
        message:
            'SPA catch-all rewrite poisoning: $path returned HTTP '
            '${resp.statusCode} ($contentType) with Cache-Control '
            '"${resp.headers['cache-control']}".$wasmDetail Exclude static '
            'asset paths from SPA rewrites.',
      ),
    );
  }

  Future<HostPlatform> _checkIndexAndConditional({
    required Uri baseUri,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    var indexUri = baseUri.resolve('index.html');
    var indexLabel = 'index.html';
    var indexResp = await _client.get(indexUri);
    if (indexResp.statusCode == 404) {
      indexUri = baseUri.resolve('./');
      indexLabel = '/';
      indexResp = await _client.get(indexUri);
    }
    artifacts.indexResponse = indexResp;
    final detected = _detectPlatform(currentPlatform, indexResp.headers);

    _evaluateRootResponse(
      resp: indexResp,
      label: indexLabel,
      ruleId: .indexCacheHeader,
      detectedPlatform: detected,
      findings: findings,
    );

    if (indexResp.statusCode < 400) {
      await _checkConditionalRevalidation(
        indexUri: indexUri,
        indexLabel: indexLabel,
        indexResp: indexResp,
        findings: findings,
      );
    }
    return detected;
  }

  Future<void> _checkConditionalRevalidation({
    required Uri indexUri,
    required String indexLabel,
    required http.Response indexResp,
    required List<CheckFinding> findings,
  }) async {
    final etag = indexResp.headers['etag'];
    final lastModified = indexResp.headers['last-modified'];
    if (etag == null && lastModified == null) {
      findings.add(
        CheckFinding(
          ruleId: .revalidationValidators,
          severity: .warn,
          path: indexLabel,
          message:
              'Missing ETag and Last-Modified validators; browsers cannot '
              'perform 304 conditional revalidation.',
        ),
      );
      return;
    }
    if (etag == null) return;

    var condResp = await _client.get(
      indexUri,
      headers: <String, String>{'If-None-Match': etag},
    );
    if (condResp.statusCode == 200 && !etag.startsWith('"')) {
      condResp = await _client.get(
        indexUri,
        headers: <String, String>{'If-None-Match': '"$etag"'},
      );
    }
    switch (condResp.statusCode) {
      case 304:
        findings.add(
          CheckFinding(
            ruleId: .conditionalRevalidation304,
            severity: .ok,
            path: indexLabel,
            message:
                'Conditional GET with If-None-Match returned 304 Not Modified.',
          ),
        );
      case 200 when _isLocalhost(indexUri) && !etag.startsWith('"'):
        findings.add(
          CheckFinding(
            ruleId: .conditionalRevalidation304,
            severity: .ok,
            path: indexLabel,
            message:
                'Local Firebase superstatic emulator emitted unquoted ETag '
                '($etag); production Firebase Hosting CDN serves standard 304 '
                'Not Modified.',
          ),
        );
      case 200:
        findings.add(
          CheckFinding(
            ruleId: .conditionalRevalidation304,
            severity: .warn,
            path: indexLabel,
            message:
                'Conditional GET with If-None-Match: $etag returned 200 OK '
                'instead of 304 Not Modified.',
          ),
        );
    }
  }

  Future<HostPlatform> _checkBootstrapAndAssets({
    required Uri baseUri,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    final directJsPath = _extractDirectLegacyDartJsPath(
      artifacts.indexResponse,
      baseUri,
    );
    if (directJsPath != null) {
      return _checkDirectLegacyJsAndAssets(
        baseUri: baseUri,
        directJsPath: directJsPath,
        currentPlatform: currentPlatform,
        findings: findings,
        artifacts: artifacts,
      );
    }

    final bootstrapUri = baseUri.resolve('flutter_bootstrap.js');
    final bootstrapResp = await _client.get(bootstrapUri);
    artifacts.bootstrapResponse = bootstrapResp;
    var detected = _detectPlatform(currentPlatform, bootstrapResp.headers);

    if (_isHtmlSpaFallback(bootstrapResp)) {
      _recordSpaFallbackFinding(
        path: 'flutter_bootstrap.js',
        resp: bootstrapResp,
        findings: findings,
      );
      return _probeDefaultUnhashedManifest(
        baseUri: baseUri,
        currentPlatform: detected,
        findings: findings,
        artifacts: artifacts,
      );
    }

    _evaluateRootResponse(
      resp: bootstrapResp,
      label: 'flutter_bootstrap.js',
      ruleId: .bootstrapCacheHeader,
      detectedPlatform: detected,
      findings: findings,
    );

    if (bootstrapResp.statusCode != 200) {
      return detected;
    }

    _evaluateWasmBuildTarget(bootstrapResp.body, findings);

    final targets = _extractTargets(bootstrapResp.body);
    final sawManifest = targets.any((_AssetTarget t) => t.isManifest);

    for (final target in targets) {
      detected = await _probeAssetTarget(
        baseUri: baseUri,
        target: target,
        currentPlatform: detected,
        findings: findings,
        artifacts: artifacts,
      );
    }

    if (!sawManifest) {
      detected = await _probeDefaultUnhashedManifest(
        baseUri: baseUri,
        currentPlatform: detected,
        findings: findings,
        artifacts: artifacts,
      );
    }

    return _probePrecacheManifest(
      baseUri: baseUri,
      targets: targets,
      currentPlatform: detected,
      findings: findings,
      artifacts: artifacts,
    );
  }

  static String? _extractDirectLegacyDartJsPath(
    http.Response? indexResp,
    Uri baseUri,
  ) {
    if (indexResp == null || indexResp.statusCode >= 400) return null;
    return WrapperDetector.detect(
      indexResp.body,
      baseUri: baseUri,
    ).directLegacyDartJsPath;
  }

  Future<HostPlatform> _checkDirectLegacyJsAndAssets({
    required Uri baseUri,
    required String directJsPath,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    _recordDirectJsWasmFinding(directJsPath, findings);
    final target = _AssetTarget(
      label: 'mainJsPath',
      path: directJsPath,
      isHashed: isContentHashedPath(directJsPath),
      isManifest: false,
    );
    final detected = await _probeAssetTarget(
      baseUri: baseUri,
      target: target,
      currentPlatform: currentPlatform,
      findings: findings,
      artifacts: artifacts,
    );
    return _probeDefaultUnhashedManifest(
      baseUri: baseUri,
      currentPlatform: detected,
      findings: findings,
      artifacts: artifacts,
    );
  }

  void _recordDirectJsWasmFinding(
    String directJsPath,
    List<CheckFinding> findings,
  ) {
    if (requireWasm) {
      findings.add(
        CheckFinding(
          ruleId: .wasmBuildTarget,
          severity: .warn,
          path: directJsPath,
          message:
              'No WebAssembly (dart2wasm) build target detected (direct JS '
              'loader $directJsPath without flutter_bootstrap.js). Build with '
              '"flutter build web --wasm --web-content-hash" '
              '(or pass --no-wasm if intentionally JS-only).',
        ),
      );
    } else {
      findings.add(
        CheckFinding(
          ruleId: .wasmBuildTarget,
          severity: .ok,
          path: directJsPath,
          message:
              'JS-only build target ($directJsPath) allowed via --no-wasm.',
        ),
      );
    }
  }

  static String _stripJsComments(String source) => source
      .replaceAll(RegExp(r'/\*[\s\S]*?\*/'), '')
      .replaceAll(RegExp(r'^\s*//.*$', multiLine: true), '');

  void _evaluateWasmBuildTarget(
    String bootstrapBody,
    List<CheckFinding> findings,
  ) {
    final stripped = _stripJsComments(bootstrapBody);
    final wasmPathReg = RegExp(r'"mainWasmPath"\s*:\s*"([^"]*)"');
    final Match? wasmMatch = wasmPathReg.firstMatch(stripped);
    final mainWasmPath = wasmMatch?.group(1)?.trim();
    final hasNonEmptyWasmPath = mainWasmPath != null && mainWasmPath.isNotEmpty;
    final hasExplicitEmptyWasmPath = wasmMatch != null && !hasNonEmptyWasmPath;
    final hasDart2Wasm =
        hasNonEmptyWasmPath ||
        (!hasExplicitEmptyWasmPath &&
            RegExp(r'"compileTarget"\s*:\s*"dart2wasm"').hasMatch(stripped));

    if (hasDart2Wasm) {
      final label = hasNonEmptyWasmPath ? mainWasmPath : 'dart2wasm';
      findings.add(
        CheckFinding(
          ruleId: .wasmBuildTarget,
          severity: .ok,
          path: 'flutter_bootstrap.js',
          message:
              'WebAssembly (dart2wasm) build target detected in '
              'flutter_bootstrap.js ($label).',
        ),
      );
    } else if (requireWasm) {
      findings.add(
        const CheckFinding(
          ruleId: .wasmBuildTarget,
          severity: .warn,
          path: 'flutter_bootstrap.js',
          message:
              'No WebAssembly (dart2wasm) build target detected in '
              'flutter_bootstrap.js. Build with '
              '"flutter build web --wasm --web-content-hash" '
              '(or pass --no-wasm if intentionally JS-only).',
        ),
      );
    } else {
      findings.add(
        const CheckFinding(
          ruleId: .wasmBuildTarget,
          severity: .ok,
          path: 'flutter_bootstrap.js',
          message:
              'JS-only build target in flutter_bootstrap.js allowed via '
              '--no-wasm.',
        ),
      );
    }
  }

  Future<HostPlatform> _probeAssetTarget({
    required Uri baseUri,
    required _AssetTarget target,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    final resp = await _client.get(baseUri.resolve(target.path));
    artifacts.recordTarget(target, resp);
    final detected = _detectPlatform(currentPlatform, resp.headers);

    if (resp.statusCode >= 400) {
      findings.add(
        CheckFinding(
          ruleId: target.isManifest
              ? .hashedManifestCacheHeader
              : .hashedAssetCacheHeader,
          severity: .fail,
          path: target.path,
          message: 'Returned HTTP ${resp.statusCode}.',
        ),
      );
      return detected;
    }

    if (_isHtmlSpaFallback(resp)) {
      _recordSpaFallbackFinding(
        path: target.path,
        resp: resp,
        findings: findings,
      );
      return detected;
    }

    if (target.isHashed) {
      _evaluateHashedAssetResponse(
        resp: resp,
        path: target.path,
        ruleId: target.isManifest
            ? .hashedManifestCacheHeader
            : .hashedAssetCacheHeader,
        findings: findings,
      );
    } else {
      _evaluateUnhashedAssetResponse(
        resp: resp,
        path: target.path,
        label: target.label,
        ruleId: target.isManifest
            ? .mutableAssetCacheHeader
            : .hashedAssetCacheHeader,
        findings: findings,
      );
    }

    if (!target.isManifest) {
      _evaluateMimeType(resp: resp, path: target.path, findings: findings);
      _evaluateCompression(resp: resp, path: target.path, findings: findings);
    }

    return detected;
  }

  static void _evaluateUnhashedAssetResponse({
    required http.Response resp,
    required String path,
    required String label,
    required FindingId ruleId,
    required List<CheckFinding> findings,
  }) {
    final cc = CacheDirectives.parse(resp.headers['cache-control']);
    if (!cc.isRevalidatingOrZero || !_isSharedEdgeRootCacheOk(resp, cc)) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: path,
          message:
              'Unhashed $label ($path) is cached with '
              '"${resp.headers['cache-control']}" (CDN-Cache-Control: '
              '"${resp.headers['cdn-cache-control']}"). Must revalidate '
              '(max-age=0, must-revalidate).',
        ),
      );
    } else {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .ok,
          path: path,
          message: 'Unhashed $label properly revalidates.',
        ),
      );
    }
  }

  Future<HostPlatform> _probeDefaultUnhashedManifest({
    required Uri baseUri,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    const defaultManifestPath = 'assets/AssetManifest.bin.json';
    final manifestResp = await _client.get(
      baseUri.resolve(defaultManifestPath),
    );
    artifacts.assetResponses[defaultManifestPath] = manifestResp;
    final detected = _detectPlatform(currentPlatform, manifestResp.headers);
    if (manifestResp.statusCode != 200) {
      return detected;
    }
    if (_isHtmlSpaFallback(manifestResp)) {
      _recordSpaFallbackFinding(
        path: defaultManifestPath,
        resp: manifestResp,
        findings: findings,
      );
      return detected;
    }
    _evaluateUnhashedAssetResponse(
      resp: manifestResp,
      path: defaultManifestPath,
      label: 'manifest',
      ruleId: .mutableAssetCacheHeader,
      findings: findings,
    );
    return detected;
  }

  Future<HostPlatform> _probePrecacheManifest({
    required Uri baseUri,
    required List<_AssetTarget> targets,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    const precacheManifestPath = 'precache_manifest.json';
    final manifestResp = await _client.get(
      baseUri.resolve(precacheManifestPath),
    );
    final detected = _detectPlatform(currentPlatform, manifestResp.headers);
    if (manifestResp.statusCode != 200 || _isHtmlSpaFallback(manifestResp)) {
      return detected;
    }

    final Object? decoded;
    try {
      decoded = json.decode(manifestResp.body);
    } on FormatException {
      return detected;
    }
    if (decoded case {'version': 1, 'entries': final List<Object?> entries}) {
      artifacts.recordPrecache(manifestResp);
      _evaluateUnhashedAssetResponse(
        resp: manifestResp,
        path: precacheManifestPath,
        label: 'precache manifest',
        ruleId: .mutableAssetCacheHeader,
        findings: findings,
      );

      _evaluatePrecacheManifestEntries(
        entries: entries,
        targets: targets,
        findings: findings,
      );
    }
    return detected;
  }

  static void _evaluatePrecacheManifestEntries({
    required List<Object?> entries,
    required List<_AssetTarget> targets,
    required List<CheckFinding> findings,
  }) {
    final issues = <String>[];
    final manifestUrls = <String>{};

    for (final rawEntry in entries) {
      if (rawEntry is! Map<String, Object?>) continue;
      final issue = _validatePrecacheManifestEntry(rawEntry, manifestUrls);
      if (issue != null) {
        issues.add(issue);
      }
    }

    issues.addAll(_collectTargetManifestIssues(targets, manifestUrls));

    if (issues.isNotEmpty) {
      findings.add(
        CheckFinding(
          ruleId: .precacheManifestIntegrity,
          severity: .fail,
          path: 'precache_manifest.json',
          message:
              'Invalid precache_manifest.json entries: '
              '${issues.take(5).join(', ')}.',
        ),
      );
    } else {
      findings.add(
        const CheckFinding(
          ruleId: .precacheManifestIntegrity,
          severity: .ok,
          path: 'precache_manifest.json',
          message:
              'All entries in precache_manifest.json have consistent content '
              'hashes and urlHashed flags.',
        ),
      );
    }
  }

  static List<String> _collectTargetManifestIssues(
    List<_AssetTarget> targets,
    Set<String> manifestUrls,
  ) {
    if (targets.isEmpty) return const <String>[];
    final issues = <String>[];
    if (!targets.any((_AssetTarget t) => t.isHashed)) {
      issues.add('stale precache_manifest.json served on unhashed deployment');
    }
    final activeEntrypoints = targets
        .where((_AssetTarget t) => !t.isManifest)
        .map((_AssetTarget t) => t.path)
        .toSet();
    for (final path in activeEntrypoints) {
      if (!manifestUrls.contains(path)) {
        issues.add('$path missing from precache_manifest.json');
      }
    }
    if (activeEntrypoints.isEmpty) return issues;
    final activeBuildDirs = <String>{
      for (final path in activeEntrypoints)
        if (_flutterBuildDirPrefix(path) case final String prefix) prefix,
    };
    for (final url in manifestUrls) {
      if (_mainEntrypointPattern.hasMatch(url) &&
          !activeEntrypoints.contains(url)) {
        issues.add('$url (stale entrypoint not in flutter_bootstrap.js)');
      } else if (_isStaleFlutterBuildArtifact(url, activeBuildDirs)) {
        issues.add('$url (stale flutter_build artifact not in active build)');
      }
    }
    return issues;
  }

  static String? _flutterBuildDirPrefix(String url) {
    if (!_flutterBuildHashedRelativePattern.hasMatch(url)) return null;
    final segments = url.split('/');
    return '${segments[0]}/${segments[1]}';
  }

  static bool _isStaleFlutterBuildArtifact(
    String url,
    Set<String> activeBuildDirs,
  ) {
    if (activeBuildDirs.isEmpty) return false;
    final prefix = _flutterBuildDirPrefix(url);
    return prefix != null && !activeBuildDirs.contains(prefix);
  }

  static String? _validatePrecacheManifestEntry(
    Map<String, Object?> entry,
    Set<String> manifestUrls,
  ) {
    if (entry case {
      'url': final String rawUrl,
      'hash': final String rawHash,
      'urlHashed': final bool rawUrlHashed,
    }) {
      final cleanUrl = _normalizeRelativePath(rawUrl);
      manifestUrls.add(cleanUrl);
      if (_isExcludedPrecacheArtifact(cleanUrl)) {
        return '$cleanUrl (non-runtime artifact must be excluded)';
      }
      if (!_isValidPrecacheUrlHashed(cleanUrl, rawHash, rawUrlHashed)) {
        return '$cleanUrl (hash=$rawHash, urlHashed=$rawUrlHashed)';
      }
      return null;
    }
    return 'malformed entry ($entry)';
  }

  static bool _isValidPrecacheUrlHashed(
    String cleanUrl,
    String rawHash,
    bool rawUrlHashed,
  ) {
    if (_flutterBuildHashedRelativePattern.hasMatch(cleanUrl)) {
      return rawUrlHashed && _hexHashPattern.hasMatch(rawHash);
    }
    final basename = p.url.basename(cleanUrl);
    final hashMatchesFilename =
        basename.contains('.$rawHash.') || basename.endsWith('.$rawHash');
    final hasFilenameHash = _hashedEntryFilenamePattern.hasMatch(basename);
    return rawUrlHashed == hashMatchesFilename &&
        (!hasFilenameHash || rawUrlHashed);
  }

  static bool _isExcludedPrecacheArtifact(String url) =>
      url.endsWith('.map') ||
      url.endsWith('.symbols') ||
      url.endsWith('.info.json');

  Future<HostPlatform> _probeMissingHashedAssets({
    required Uri baseUri,
    required HostPlatform currentPlatform,
    required List<CheckFinding> findings,
    required _ArtifactCollector artifacts,
  }) async {
    final usesFlutterBuildDir = artifacts.assetResponses.keys.any(
      _flutterBuildHashedRelativePattern.hasMatch,
    );
    final missingProbes = usesFlutterBuildDir
        ? const <String>[
            'flutter_build/00000000/main.dart.js',
            'flutter_build/00000000/main.dart.wasm',
            'assets/__cache_check_missing__.00000000.png',
          ]
        : const <String>[
            'main.dart.00000000.js',
            'main.dart.00000000.wasm',
            'assets/__cache_check_missing__.00000000.png',
          ];
    var detected = currentPlatform;
    for (final probePath in missingProbes) {
      final probeResp = await _client.get(baseUri.resolve(probePath));
      artifacts.missingProbeResponses[probePath] = probeResp;
      detected = _detectPlatform(detected, probeResp.headers);
      _evaluateMissingProbeResponse(
        baseUri: baseUri,
        probePath: probePath,
        probeResp: probeResp,
        detectedPlatform: detected,
        findings: findings,
      );
    }
    return detected;
  }

  void _evaluateMissingProbeResponse({
    required Uri baseUri,
    required String probePath,
    required http.Response probeResp,
    required HostPlatform detectedPlatform,
    required List<CheckFinding> findings,
  }) {
    final contentType = (probeResp.headers['content-type'] ?? '').toLowerCase();
    if (probeResp.statusCode == 200 ||
        (probeResp.statusCode != 404 && contentType.contains('text/html'))) {
      _recordSpaFallbackFinding(
        path: probePath,
        resp: probeResp,
        findings: findings,
      );
    } else if (probeResp.statusCode == 404) {
      findings.add(
        CheckFinding(
          ruleId: .spaRewritePoisoning,
          severity: .ok,
          path: probePath,
          message: 'Missing hashed asset returned 404 Not Found.',
        ),
      );
      _evaluateNegativeCache404(
        baseUri: baseUri,
        resp: probeResp,
        path: probePath,
        detectedPlatform: detectedPlatform,
        findings: findings,
      );
    }
  }

  void _evaluateRootResponse({
    required http.Response resp,
    required String label,
    required FindingId ruleId,
    required HostPlatform detectedPlatform,
    required List<CheckFinding> findings,
  }) {
    if (resp.statusCode >= 400) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: label,
          message: 'Returned HTTP ${resp.statusCode}.',
        ),
      );
      return;
    }

    final rawCc = resp.headers['cache-control'];
    if (rawCc == null || rawCc.trim().isEmpty) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: label,
          message:
              'Missing Cache-Control header! Must be max-age=0, '
              'must-revalidate (or no-cache).',
        ),
      );
      return;
    }

    final cc = CacheDirectives.parse(rawCc);
    if (!cc.isRevalidatingOrZero || !_isSharedEdgeRootCacheOk(resp, cc)) {
      final fbPrescription = detectedPlatform == .firebase
          ? ' On Firebase Hosting, add a {"source": "**"} rule with '
                '"max-age=0, must-revalidate" to override the 3600s default '
                'while keeping Fastly edge 304s.'
          : '';
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: label,
          message:
              'Risky caching headers on root $label (Cache-Control: "$rawCc", '
              'CDN-Cache-Control: "${resp.headers['cdn-cache-control']}"). '
              'Both browser and shared CDN TTL must be <= 0.$fbPrescription',
        ),
      );
      return;
    }

    findings.add(
      CheckFinding(
        ruleId: ruleId,
        severity: .ok,
        path: label,
        message: 'Revalidating ($rawCc).',
      ),
    );

    if (detectedPlatform == .firebase &&
        (cc.noCache || cc.noStore || cc.privateDirective)) {
      findings.add(
        CheckFinding(
          ruleId: .firebaseFastlyCachePass,
          severity: .warn,
          path: label,
          message:
              'Firebase Hosting Fastly VCL executes return(pass) when '
              'Cache-Control contains no-cache, no-store, or private, '
              'disabling edge 304 caching. Prefer '
              '"max-age=0, must-revalidate".',
        ),
      );
    }
  }

  static bool _isSharedEdgeRootCacheOk(http.Response resp, CacheDirectives cc) {
    final rawCdn =
        resp.headers['cdn-cache-control'] ?? resp.headers['surrogate-control'];
    if (rawCdn != null) {
      return CacheDirectives.parse(rawCdn).isSharedEdgeRevalidatingOrZero;
    }
    return cc.sMaxAge == null || cc.sMaxAge! <= 0;
  }

  void _evaluateHashedAssetResponse({
    required http.Response resp,
    required String path,
    required FindingId ruleId,
    required List<CheckFinding> findings,
  }) {
    final rawCc = resp.headers['cache-control'];
    if (rawCc == null || rawCc.trim().isEmpty) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: path,
          message:
              'Missing Cache-Control header on hashed asset! Expected '
              '"public, max-age=31536000, immutable".',
        ),
      );
      return;
    }

    final cc = CacheDirectives.parse(rawCc);
    if (cc.noCache ||
        cc.noStore ||
        cc.privateDirective ||
        cc.maxAge == null ||
        cc.maxAge! < 31_536_000 ||
        (cc.sMaxAge != null && cc.sMaxAge! < 31_536_000)) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .fail,
          path: path,
          message:
              'Hashed asset $path has insufficient or private caching '
              '("$rawCc"). Expected "public, max-age=31536000, immutable".',
        ),
      );
      return;
    }

    if (!cc.immutable) {
      findings.add(
        CheckFinding(
          ruleId: ruleId,
          severity: .warn,
          path: path,
          message:
              'Hashed asset $path has max-age=${cc.maxAge} but is missing '
              '"immutable" ("$rawCc"). Add "immutable" to skip reload '
              'revalidation.',
        ),
      );
      return;
    }

    findings.add(
      CheckFinding(
        ruleId: ruleId,
        severity: .ok,
        path: path,
        message: 'Aggressively cached ($rawCc).',
      ),
    );
  }

  void _evaluateMimeType({
    required http.Response resp,
    required String path,
    required List<CheckFinding> findings,
  }) {
    final rawContentType = resp.headers['content-type'];
    if (rawContentType == null || rawContentType.trim().isEmpty) return;
    final mediaType = rawContentType.split(';').first.trim().toLowerCase();

    final normalizedPath = stripQueryAndFragment(path).toLowerCase();
    if (normalizedPath.endsWith('.wasm')) {
      if (mediaType != 'application/wasm') {
        findings.add(
          CheckFinding(
            ruleId: .wasmMimeType,
            severity: .fail,
            path: path,
            message:
                'Invalid .wasm MIME type "$rawContentType". '
                'WebAssembly.instantiateStreaming requires '
                '"application/wasm".',
          ),
        );
      } else {
        findings.add(
          CheckFinding(
            ruleId: .wasmMimeType,
            severity: .ok,
            path: path,
            message: 'Valid .wasm MIME type ($mediaType).',
          ),
        );
      }
    } else if (normalizedPath.endsWith('.mjs') ||
        normalizedPath.endsWith('.js')) {
      if (mediaType != 'text/javascript' &&
          mediaType != 'application/javascript') {
        findings.add(
          CheckFinding(
            ruleId: .javascriptMimeType,
            severity: .fail,
            path: path,
            message:
                'Invalid JavaScript MIME type "$rawContentType" for $path. '
                'Must be "text/javascript" or "application/javascript".',
          ),
        );
      } else {
        findings.add(
          CheckFinding(
            ruleId: .javascriptMimeType,
            severity: .ok,
            path: path,
            message: 'Valid JavaScript MIME type ($mediaType).',
          ),
        );
      }
    }
  }

  static bool _isLocalhost(Uri uri) => switch (uri.host) {
    '127.0.0.1' || 'localhost' || '::1' || '[::1]' => true,
    _ => false,
  };

  static bool _isLocalSuperstatic404(Uri baseUri, http.Response resp) {
    if (!_isLocalhost(baseUri)) return false;
    final csp = resp.headers['content-security-policy'] ?? '';
    final etag = resp.headers['etag'] ?? '';
    return csp.contains("default-src 'none'") ||
        (etag.isNotEmpty && !etag.startsWith('"'));
  }

  static bool _isLocalSuperstaticUncompressed(http.Response resp) {
    final reqUrl = resp.request?.url;
    if (reqUrl == null || !_isLocalhost(reqUrl)) return false;
    final etag = resp.headers['etag'] ?? '';
    return etag.isNotEmpty && !etag.startsWith('"');
  }

  void _evaluateCompression({
    required http.Response resp,
    required String path,
    required List<CheckFinding> findings,
  }) {
    final headerLength =
        int.tryParse(resp.headers['content-length'] ?? '') ?? 0;
    final contentLength = headerLength > resp.bodyBytes.length
        ? headerLength
        : resp.bodyBytes.length;
    if (contentLength <= minCompressionBytes) return;

    final encoding = (resp.headers['content-encoding'] ?? '').toLowerCase();
    final isCompressed =
        encoding.contains('br') ||
        encoding.contains('gzip') ||
        encoding.contains('zstd');

    if (!isCompressed) {
      if (_isLocalSuperstaticUncompressed(resp)) {
        findings.add(
          CheckFinding(
            ruleId: .payloadCompression,
            severity: .ok,
            path: path,
            message:
                'Local Firebase superstatic emulator serves uncompressed '
                'payloads locally (production Firebase Hosting CDN compresses '
                'at edge).',
          ),
        );
        return;
      }
      findings.add(
        CheckFinding(
          ruleId: .payloadCompression,
          severity: .warn,
          path: path,
          message:
              'Payload ($contentLength bytes) is served without '
              'Content-Encoding (br/gzip).',
        ),
      );
      return;
    }

    final vary = (resp.headers['vary'] ?? '').toLowerCase();
    if (!vary.contains('accept-encoding') && !vary.contains('*')) {
      findings.add(
        CheckFinding(
          ruleId: .varyAcceptEncoding,
          severity: .warn,
          path: path,
          message:
              'Compressed payload ($encoding) is missing '
              '"Vary: Accept-Encoding". Shared caches may serve mismatched '
              'encodings.',
        ),
      );
    } else {
      findings.add(
        CheckFinding(
          ruleId: .payloadCompression,
          severity: .ok,
          path: path,
          message: 'Compressed ($encoding) with Vary: Accept-Encoding.',
        ),
      );
    }
  }

  void _evaluateNegativeCache404({
    required Uri baseUri,
    required http.Response resp,
    required String path,
    required HostPlatform detectedPlatform,
    required List<CheckFinding> findings,
  }) {
    final rawCc = resp.headers['cache-control'];
    final cc = CacheDirectives.parse(rawCc);
    final effectiveMaxAge = _maxNegativeCacheTtl(cc);

    if (!cc.noCache && !cc.noStore && (cc.immutable || effectiveMaxAge > 60)) {
      if (_isLocalSuperstatic404(baseUri, resp)) {
        findings.add(
          CheckFinding(
            ruleId: .negativeCache404,
            severity: .ok,
            path: path,
            message:
                'Local Firebase superstatic emulator applies request-path '
                'Cache-Control ("$rawCc") to 404s (production Firebase '
                'Hosting stages.go applies /404.html max-age=0, '
                'must-revalidate first).',
          ),
        );
        return;
      }
      final fbPrescription = detectedPlatform == .firebase
          ? ' On Firebase Hosting, add a {"source": "404.html"} rule with '
                '"max-age=0, must-revalidate".'
          : '';
      findings.add(
        CheckFinding(
          ruleId: .negativeCache404,
          severity: .fail,
          path: path,
          message:
              '404 response for hashed path carries aggressive Cache-Control: '
              '"$rawCc" (TTL=${effectiveMaxAge}s).$fbPrescription',
        ),
      );
    } else if (!cc.noCache &&
        !cc.noStore &&
        effectiveMaxAge > 0 &&
        effectiveMaxAge <= 60) {
      findings.add(
        CheckFinding(
          ruleId: .negativeCache404,
          severity: .warn,
          path: path,
          message: '404 response caches for ${effectiveMaxAge}s ("$rawCc").',
        ),
      );
    } else {
      findings.add(
        CheckFinding(
          ruleId: .negativeCache404,
          severity: .ok,
          path: path,
          message: '404 response does not cache stale missing assets.',
        ),
      );
    }
  }

  static int _maxNegativeCacheTtl(CacheDirectives cc) {
    final browser = cc.maxAge ?? 0;
    final shared = cc.sMaxAge ?? 0;
    final maxTtl = browser > shared ? browser : shared;
    return maxTtl > 0 ? maxTtl : 0;
  }

  static String _normalizeRelativePath(String rawPath) =>
      rawPath.replaceFirst(RegExp(r'^(\./|/)+'), '');

  static List<_AssetTarget> _extractTargets(String bootstrapBody) {
    final stripped = _stripJsComments(bootstrapBody);
    final targets = <_AssetTarget>[];
    final seenPaths = <String>{};
    final entryReg = RegExp(
      r'"(mainJsPath|mainWasmPath|jsSupportRuntimePath)"\s*:\s*"([^"]+)"',
    );
    for (final Match match in entryReg.allMatches(stripped)) {
      final label = match.group(1)!;
      final cleanPath = _normalizeRelativePath(match.group(2)!.trim());
      if (cleanPath.isEmpty || !seenPaths.add(cleanPath)) continue;
      targets.add(
        _AssetTarget(
          label: label,
          path: cleanPath,
          isHashed: isContentHashedPath(cleanPath),
          isManifest: false,
        ),
      );
    }

    final manifestReg = RegExp(
      r'"(assetManifest|fontManifest)"\s*:\s*"([^"]+)"',
    );
    for (final Match match in manifestReg.allMatches(stripped)) {
      final label = match.group(1)!;
      final cleanPath = _normalizeRelativePath(match.group(2)!.trim());
      if (cleanPath.isEmpty) continue;
      final resolvedPath = cleanPath.startsWith('assets/')
          ? cleanPath
          : 'assets/$cleanPath';
      if (!seenPaths.add(resolvedPath)) continue;
      targets.add(
        _AssetTarget(
          label: label,
          path: resolvedPath,
          isHashed: isContentHashedPath(resolvedPath),
          isManifest: true,
        ),
      );
    }

    return targets;
  }
}
