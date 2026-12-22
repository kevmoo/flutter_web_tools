import 'dart:convert';
import 'dart:io';

final class FirebaseConfig {
  const FirebaseConfig._();
  static const List<Map<String, Object>> defaultHeaders = <Map<String, Object>>[
    <String, Object>{
      'source': '**',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'max-age=0, must-revalidate',
        },
      ],
    },
    <String, Object>{
      'source': 'flutter_build/**',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'public, max-age=31536000, immutable',
        },
      ],
    },
    <String, Object>{
      'source': '**/main.dart.*.{js,wasm,mjs}',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'public, max-age=31536000, immutable',
        },
      ],
    },
    <String, Object>{
      'source': 'assets/**',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'public, max-age=31536000, immutable',
        },
      ],
    },
    <String, Object>{
      'source':
          'assets/@(AssetManifest.json|AssetManifest.bin|'
          'AssetManifest.bin.json|FontManifest.json|NOTICES)',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'max-age=0, must-revalidate',
        },
      ],
    },
    <String, Object>{
      'source': '404.html',
      'headers': <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'max-age=0, must-revalidate',
        },
      ],
    },
  ];

  static const String _legacyEntrypointsGlob =
      '**/{index.html,flutter_bootstrap.js,flutter.js,'
      'flutter_service_worker.js,manifest.json,version.json}';

  static const Set<String> _legacySources = <String>{
    _legacyEntrypointsGlob,
    '**/*.part.{js,wasm}',
    '**/_module*.wasm',
  };

  /// SPA catch-all rewrite glob that excludes Flutter static asset and code
  /// directories while preserving client routes.
  ///
  /// Uses a leading-slash brace expansion with per-segment `!(...)` extglobs
  /// rather than `!(/assets/**|...)` so it works identically in both
  /// production Firebase Hosting (`glob.go`) and the local Firebase Hosting
  /// emulator (`superstatic`'s `glob-slasher` mangles leading `!(/...)` into
  /// `!/(/...)`, causing it to match every path).
  static const String guardedSpaRewriteSource =
      '/{,!(assets|canvaskit|flutter_build|icons|main.dart.*),'
      '!(assets|canvaskit|flutter_build|icons|main.dart.*)/**}';

  static void configure({
    required String filePath,
    required bool addPredeploy,
    bool wasm = true,
    String? site,
  }) {
    final file = File(filePath);
    final config = _loadConfigFile(file, filePath);

    applyUpdates(
      config,
      filePath: filePath,
      addPredeploy: addPredeploy,
      wasm: wasm,
      site: site,
    );

    final updatedJson = const JsonEncoder.withIndent('  ').convert(config);
    file.writeAsStringSync('$updatedJson\n');
    print('✅ Successfully updated $filePath with caching rules.');
  }

  /// Audits [filePath] without modifying disk, returning `true` if its
  /// configuration already matches what [configure] would produce.
  static bool check({
    required String filePath,
    required bool addPredeploy,
    bool wasm = true,
    String? site,
  }) {
    final file = File(filePath);
    if (!file.existsSync()) {
      print('❌ $filePath does not exist.');
      return false;
    }
    final original = _loadConfigFile(file, filePath);
    final candidate = jsonDecode(jsonEncode(original)) as Map<String, Object?>;
    _applyHostingConfig(
      config: candidate,
      filePath: filePath,
      addPredeploy: addPredeploy,
      wasm: wasm,
      site: site,
      quiet: true,
    );
    final upToDate = _jsonDeepEquals(original, candidate);
    if (upToDate) {
      print('✅ $filePath is up to date.');
    } else {
      print('❌ $filePath needs updates (run without --check to apply).');
    }
    return upToDate;
  }

  static void applyUpdates(
    Map<String, Object?> root, {
    String filePath = 'firebase.json',
    bool addPredeploy = true,
    bool wasm = true,
    String? site,
  }) {
    _applyHostingConfig(
      config: root,
      filePath: filePath,
      addPredeploy: addPredeploy,
      wasm: wasm,
      site: site,
      quiet: false,
    );
  }

  static Map<String, Object?> _loadConfigFile(File file, String filePath) {
    if (!file.existsSync()) {
      print('Creating new $filePath...');
      return <String, Object?>{};
    }
    final content = file.readAsStringSync();
    if (content.trim().isEmpty) {
      return <String, Object?>{};
    }
    try {
      final Object? decoded = jsonDecode(content);
      if (decoded is Map<String, Object?>) {
        return decoded;
      }
      throw FormatException('Expected a JSON object in $filePath.');
    } on FormatException catch (e) {
      throw FormatException('Failed to parse $filePath: ${e.message}');
    }
  }

  static void _applyHostingConfig({
    required Map<String, Object?> config,
    required String filePath,
    required bool addPredeploy,
    required bool wasm,
    required String? site,
    required bool quiet,
  }) {
    final hostingObj =
        config['hosting'] ??
        (config['hosting'] = <String, Object?>{'public': 'build/web'});

    switch (hostingObj) {
      case final Map<String, Object?> hosting:
        _applySingleHosting(
          hosting,
          filePath: filePath,
          addPredeploy: addPredeploy,
          wasm: wasm,
          site: site,
          quiet: quiet,
        );
      case final List<Object?> hostingList:
        _applyHostingList(
          hostingList,
          filePath: filePath,
          addPredeploy: addPredeploy,
          wasm: wasm,
          site: site,
          quiet: quiet,
        );
      default:
        throw FormatException('Unexpected type for "hosting" in $filePath.');
    }
  }

  static void _applySingleHosting(
    Map<String, Object?> hosting, {
    required String filePath,
    required bool addPredeploy,
    required bool wasm,
    required String? site,
    required bool quiet,
  }) {
    if (site != null && !_matchesSite(hosting, site)) {
      throw FormatException(
        'No hosting entry matched --site "$site" in $filePath '
        '(available: ${_availableSiteNames(<Map<String, Object?>>[hosting])}).',
      );
    }
    if (site == null && _isRedirectOnlyHosting(hosting)) {
      _logSkipRedirectOnly(hosting, quiet: quiet);
      return;
    }
    _configureHostingSection(hosting, addPredeploy, wasm: wasm, quiet: quiet);
  }

  static void _applyHostingList(
    List<Object?> hostingList, {
    required String filePath,
    required bool addPredeploy,
    required bool wasm,
    required String? site,
    required bool quiet,
  }) {
    final entries = hostingList.whereType<Map<String, Object?>>().toList();
    if (site != null) {
      final matches = entries
          .where((Map<String, Object?> entry) => _matchesSite(entry, site))
          .toList();
      if (matches.isEmpty) {
        throw FormatException(
          'No hosting entry matched --site "$site" in $filePath '
          '(available: ${_availableSiteNames(entries)}).',
        );
      }
      for (final item in matches) {
        _configureHostingSection(item, addPredeploy, wasm: wasm, quiet: quiet);
      }
      return;
    }
    for (final item in entries) {
      if (_isRedirectOnlyHosting(item)) {
        _logSkipRedirectOnly(item, quiet: quiet);
        continue;
      }
      _configureHostingSection(item, addPredeploy, wasm: wasm, quiet: quiet);
    }
  }

  static bool _matchesSite(Map<String, Object?> entry, String site) =>
      entry['site'] == site || entry['target'] == site;

  static String _availableSiteNames(List<Map<String, Object?>> entries) {
    final names = <String>[
      for (final entry in entries)
        if (_siteLabel(entry) case final String label) label,
    ];
    return names.isEmpty ? 'none' : names.join(', ');
  }

  static String? _siteLabel(Map<String, Object?> entry) {
    if (entry['site'] case final String site when site.isNotEmpty) return site;
    if (entry['target'] case final String target when target.isNotEmpty) {
      return target;
    }
    return null;
  }

  static bool _isRedirectOnlyHosting(Map<String, Object?> entry) {
    final redirects = entry['redirects'];
    if (redirects is! List<Object?>) return false;
    return redirects.whereType<Map<String, Object?>>().any(
      (Map<String, Object?> rule) =>
          rule['source'] == '**' || rule['source'] == '**/*',
    );
  }

  static void _log(String message, {required bool quiet}) {
    if (!quiet) print(message);
  }

  static void _logSkipRedirectOnly(
    Map<String, Object?> entry, {
    required bool quiet,
  }) {
    final label = _siteLabel(entry);
    final suffix = label == null ? '' : ' "$label"';
    _log('Skipping redirect-only hosting entry$suffix.', quiet: quiet);
  }

  static void _configureHostingSection(
    Map<String, Object?> hosting,
    bool addPredeploy, {
    required bool wasm,
    required bool quiet,
  }) {
    _configureHeaders(hosting);
    _guardSpaRewrites(hosting);
    if (addPredeploy) {
      _configurePredeploy(hosting, wasm: wasm, quiet: quiet);
    }
  }

  static void _configureHeaders(Map<String, Object?> hosting) {
    final existingHeaders =
        (hosting['headers'] as List<Object?>?) ?? <Object?>[];
    final canonicalSources = <String>{
      for (final Map<String, Object> rule in defaultHeaders)
        rule['source']! as String,
    };

    final preservedByCanonical = <String, List<Object?>>{};
    final customHeaders = <Object?>[];

    for (final item in existingHeaders) {
      if (item is! Map<String, Object?>) {
        customHeaders.add(item);
        continue;
      }
      final source = item['source'];
      if (source is String && canonicalSources.contains(source)) {
        preservedByCanonical
            .putIfAbsent(source, () => <Object?>[])
            .addAll(_nonCacheControlHeaders(item));
      } else if (source is String && _legacySources.contains(source)) {
        final kept = _nonCacheControlHeaders(item);
        if (kept.isNotEmpty) {
          customHeaders.add(<String, Object?>{...item, 'headers': kept});
        }
      } else {
        customHeaders.add(item);
      }
    }

    final mergedDefaults = <Map<String, Object?>>[
      for (final rule in defaultHeaders)
        _buildMergedCanonicalRule(
          rule,
          preservedByCanonical[rule['source']! as String],
        ),
    ];

    hosting['headers'] = <Object?>[...mergedDefaults, ...customHeaders];
  }

  static Map<String, Object?> _buildMergedCanonicalRule(
    Map<String, Object> template,
    List<Object?>? extraHeaders,
  ) {
    final baseHeaders = template['headers']! as List<Map<String, String>>;
    return <String, Object?>{
      'source': template['source']! as String,
      'headers': <Object?>[
        for (final header in baseHeaders) Map<String, String>.of(header),
        ...?extraHeaders,
      ],
    };
  }

  static List<Object?> _nonCacheControlHeaders(Map<String, Object?> rule) {
    final headers = rule['headers'];
    if (headers is! List<Object?>) return const <Object?>[];
    return <Object?>[
      for (final Object? header in headers)
        if (!_isCacheControlHeader(header)) header,
    ];
  }

  static bool _isCacheControlHeader(Object? header) =>
      header is Map<String, Object?> &&
      header['key'] is String &&
      (header['key']! as String).toLowerCase() == 'cache-control';

  static void _guardSpaRewrites(Map<String, Object?> hosting) {
    final rewrites = hosting['rewrites'];
    if (rewrites is! List<Object?>) return;

    for (final item in rewrites.whereType<Map<String, Object?>>()) {
      if (item case {
        'source':
            '**' ||
            '**/*' ||
            '!/@(assets|canvaskit|icons|main.dart.*)/**' ||
            '!/@(assets|canvaskit)/**' ||
            '!(/assets/**|/canvaskit/**|/icons/**|/main.dart.*)' ||
            '!(/assets/**|/canvaskit/**|/flutter_build/**|/icons/**|/main.dart.*)',
        'destination': '/index.html' || 'index.html',
      }) {
        item['source'] = guardedSpaRewriteSource;
      }
    }
  }

  static void _configurePredeploy(
    Map<String, Object?> hosting, {
    required bool wasm,
    required bool quiet,
  }) {
    final targetCommand = wasm
        ? 'flutter build web --wasm --web-content-hash'
        : 'flutter build web --web-content-hash';
    switch (hosting['predeploy']) {
      case null:
        hosting['predeploy'] = <String>[targetCommand];
        _log('Added "$targetCommand" to hosting.predeploy.', quiet: quiet);
      case final String predeploy:
        _configureStringPredeploy(
          hosting,
          predeploy,
          targetCommand,
          wasm: wasm,
          quiet: quiet,
        );
      case final List<Object?> predeploy:
        _configureListPredeploy(
          predeploy,
          targetCommand,
          wasm: wasm,
          quiet: quiet,
        );
    }
  }

  static String _upgradeFlutterBuildCmd(String cmd, {required bool wasm}) {
    final segmentReg = RegExp(r'flutter\s+build\s+web([^;&|]*)');
    return cmd.replaceFirstMapped(segmentReg, (Match m) {
      var segment = m.group(0)!;
      final hadTrailingSpace = segment.endsWith(' ');
      segment = segment.trimRight();
      if (wasm) {
        segment = segment.replaceAll(RegExp(r'\s+--no-wasm\b'), '');
      }
      segment = segment.replaceAll(RegExp(r'\s+--no-web-content-hash\b'), '');
      if (wasm && !RegExp(r'(^|\s)--wasm(\s|$)').hasMatch(segment)) {
        segment = '$segment --wasm';
      }
      if (!RegExp(r'(^|\s)--web-content-hash(\s|$)').hasMatch(segment)) {
        segment = '$segment --web-content-hash';
      }
      return hadTrailingSpace ? '$segment ' : segment;
    });
  }

  static void _configureStringPredeploy(
    Map<String, Object?> hosting,
    String predeploy,
    String targetCommand, {
    required bool wasm,
    required bool quiet,
  }) {
    if (predeploy.trim().isEmpty) {
      hosting['predeploy'] = <String>[targetCommand];
      _log('Added "$targetCommand" to hosting.predeploy.', quiet: quiet);
      return;
    }
    if (!predeploy.contains('flutter build web')) {
      _log(
        '⚠️ Preserved custom predeploy command "$predeploy"; '
        'ensure it runs "$targetCommand".',
        quiet: quiet,
      );
      return;
    }
    final upgraded = _upgradeFlutterBuildCmd(predeploy, wasm: wasm);
    if (upgraded != predeploy) {
      hosting['predeploy'] = upgraded;
      _log('Updated predeploy string to "$upgraded".', quiet: quiet);
    }
  }

  static void _configureListPredeploy(
    List<Object?> predeploy,
    String targetCommand, {
    required bool wasm,
    required bool quiet,
  }) {
    if (predeploy.isEmpty) {
      predeploy.add(targetCommand);
      _log('Added "$targetCommand" to predeploy array.', quiet: quiet);
      return;
    }
    var foundFlutterBuild = false;
    for (var i = 0; i < predeploy.length; i++) {
      if (_upgradeListPredeployEntry(predeploy, i, wasm: wasm, quiet: quiet)) {
        foundFlutterBuild = true;
      }
    }
    if (!foundFlutterBuild) {
      _log(
        '⚠️ Preserved custom predeploy commands; '
        'ensure they run "$targetCommand".',
        quiet: quiet,
      );
    }
  }

  static bool _upgradeListPredeployEntry(
    List<Object?> predeploy,
    int index, {
    required bool wasm,
    required bool quiet,
  }) {
    final cmd = predeploy[index];
    if (cmd is! String || !cmd.contains('flutter build web')) return false;
    final upgraded = _upgradeFlutterBuildCmd(cmd, wasm: wasm);
    if (upgraded != cmd) {
      predeploy[index] = upgraded;
      _log('Updated predeploy command to "$upgraded".', quiet: quiet);
    }
    return true;
  }

  static bool _jsonDeepEquals(Object? a, Object? b) {
    if (identical(a, b)) return true;
    if (a is Map<Object?, Object?> && b is Map<Object?, Object?>) {
      return _jsonMapEquals(a, b);
    }
    if (a is List<Object?> && b is List<Object?>) {
      return _jsonListEquals(a, b);
    }
    return a == b;
  }

  static bool _jsonMapEquals(Map<Object?, Object?> a, Map<Object?, Object?> b) {
    if (a.length != b.length) return false;
    for (final entry in a.entries) {
      if (!b.containsKey(entry.key) ||
          !_jsonDeepEquals(entry.value, b[entry.key])) {
        return false;
      }
    }
    return true;
  }

  static bool _jsonListEquals(List<Object?> a, List<Object?> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (!_jsonDeepEquals(a[i], b[i])) return false;
    }
    return true;
  }
}
