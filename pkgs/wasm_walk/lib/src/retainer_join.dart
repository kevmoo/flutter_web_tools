// Copyright 2026 Google LLC
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright
//       notice, this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//     * Neither the name of Google LLC nor the names of its contributors may
//       be used to endorse or promote products derived from this software
//       without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

import 'dart:typed_data';

import 'manifest.dart';
import 'retainer_graph.dart';
import 'treemap_exporter.dart';

/// How a Wasm function from [ProbeManifest] was matched to a [RetainerNode].
enum JoinMatchKind {
  /// Exact `(libraryUri, className, memberName)` match with no normalization.
  exact('exact'),

  /// Matched after normalizing `dart2wasm` symbol suffixes or source-map URIs.
  normalized('normalized'),

  /// Matched via package-scoped, SDK-scoped, or unambiguous symbol fallback.
  fallback('fallback'),

  /// Could not be attributed to any member node in the retainer graph.
  unmatched('unmatched');

  /// Stable wire name used in JSON output.
  final String wireName;

  const JoinMatchKind(this.wireName);
}

/// Details of an unmatched Wasm function preserved for attribution
/// transparency.
final class UnmatchedFunctionInfo {
  /// Raw symbol name from [ProbeManifest].
  final String symbolName;

  /// Primary mapped source file URI, if available.
  final String? fileUri;

  /// Attribution category (for example `runtime_stub`, `closure_wrapper`, or
  /// `unmatched_dart`).
  final String category;

  /// Total pre-instrumentation Wasm Code bytes for this function.
  final int totalBytes;

  /// Zero-hit Wasm Code bytes for this function.
  final int unhitBytes;

  /// Creates an immutable [UnmatchedFunctionInfo].
  const UnmatchedFunctionInfo({
    required this.symbolName,
    required this.category,
    required this.totalBytes,
    required this.unhitBytes,
    this.fileUri,
  });

  /// Serializes this record to JSON.
  Map<String, Object?> toJson() => {
    'symbolName': symbolName,
    if (fileUri != null) 'fileUri': fileUri,
    'category': category,
    'totalBytes': totalBytes,
    'unhitBytes': unhitBytes,
  };
}

/// Transparent attribution coverage statistics for joining a [ProbeManifest]
/// onto a [RetainerGraph].
final class JoinStats {
  /// Total defined Wasm functions processed from the manifest.
  final int totalFunctions;

  /// Number of Wasm functions attributed to a [RetainerNode].
  final int matchedFunctions;

  /// Number of Wasm functions that could not be attributed to any node.
  final int unmatchedFunctions;

  /// Functions matched via exact `(libraryUri, className, memberName)`.
  final int exactMatches;

  /// Functions matched after symbol/URI normalization.
  final int normalizedMatches;

  /// Functions matched via package, SDK, or unambiguous symbol fallback.
  final int fallbackMatches;

  /// Total pre-instrumentation Code bytes across all manifest functions.
  final int totalBytes;

  /// Pre-instrumentation Code bytes attributed to graph nodes.
  final int matchedTotalBytes;

  /// Pre-instrumentation Code bytes not attributed to any graph node.
  final int unmatchedTotalBytes;

  /// Total zero-hit Code bytes across all manifest functions.
  final int totalUnhitBytes;

  /// Zero-hit Code bytes attributed to graph nodes.
  final int matchedUnhitBytes;

  /// Zero-hit Code bytes not attributed to any graph node.
  final int unmatchedUnhitBytes;

  /// Unmatched total bytes broken down by [UnmatchedFunctionInfo.category].
  final Map<String, int> unmatchedBytesByCategory;

  /// Unmatched zero-hit bytes broken down by [UnmatchedFunctionInfo.category].
  final Map<String, int> unmatchedUnhitBytesByCategory;

  /// Top unmatched functions sorted by descending `unhitBytes`, then
  /// `totalBytes`.
  final List<UnmatchedFunctionInfo> topUnmatched;

  /// Creates an immutable [JoinStats].
  const JoinStats({
    required this.totalFunctions,
    required this.matchedFunctions,
    required this.unmatchedFunctions,
    required this.exactMatches,
    required this.normalizedMatches,
    required this.fallbackMatches,
    required this.totalBytes,
    required this.matchedTotalBytes,
    required this.unmatchedTotalBytes,
    required this.totalUnhitBytes,
    required this.matchedUnhitBytes,
    required this.unmatchedUnhitBytes,
    required this.unmatchedBytesByCategory,
    required this.unmatchedUnhitBytesByCategory,
    required this.topUnmatched,
  });

  /// Fraction of manifest functions attributed to graph nodes (`0.0 .. 1.0`).
  double get matchRate =>
      totalFunctions == 0 ? 1.0 : matchedFunctions / totalFunctions;

  /// Fraction of total Wasm code bytes attributed to graph nodes.
  double get totalByteMatchRate =>
      totalBytes == 0 ? 1.0 : matchedTotalBytes / totalBytes;

  /// Fraction of zero-hit Wasm code bytes attributed to graph nodes.
  double get unhitByteMatchRate =>
      totalUnhitBytes == 0 ? 1.0 : matchedUnhitBytes / totalUnhitBytes;

  /// Serializes these join statistics to JSON.
  Map<String, Object?> toJson() => {
    'totalFunctions': totalFunctions,
    'matchedFunctions': matchedFunctions,
    'unmatchedFunctions': unmatchedFunctions,
    'exactMatches': exactMatches,
    'normalizedMatches': normalizedMatches,
    'fallbackMatches': fallbackMatches,
    'matchRate': matchRate,
    'totalBytes': totalBytes,
    'matchedTotalBytes': matchedTotalBytes,
    'unmatchedTotalBytes': unmatchedTotalBytes,
    'totalByteMatchRate': totalByteMatchRate,
    'totalUnhitBytes': totalUnhitBytes,
    'matchedUnhitBytes': matchedUnhitBytes,
    'unmatchedUnhitBytes': unmatchedUnhitBytes,
    'unhitByteMatchRate': unhitByteMatchRate,
    'unmatchedBytesByCategory': unmatchedBytesByCategory,
    'unmatchedUnhitBytesByCategory': unmatchedUnhitBytesByCategory,
    'topUnmatched': [for (final item in topUnmatched) item.toJson()],
  };

  /// Formats a concise multi-line summary of attribution coverage.
  String formatSummary() {
    final fnPct = (matchRate * 100).toStringAsFixed(1);
    final unhitPct = (unhitByteMatchRate * 100).toStringAsFixed(1);
    final totalPct = (totalByteMatchRate * 100).toStringAsFixed(1);
    final buf = StringBuffer()
      ..writeln(
        'Join coverage: $matchedUnhitBytes / $totalUnhitBytes B unhit '
        '($unhitPct%) | $matchedTotalBytes / $totalBytes B total ($totalPct%)',
      )
      ..writeln(
        '  Functions matched: $matchedFunctions / $totalFunctions ($fnPct%) '
        '[exact: $exactMatches, normalized: $normalizedMatches, '
        'fallback: $fallbackMatches]',
      );
    if (unmatchedFunctions > 0) {
      final cats = _formatCategoryBreakdown(unmatchedUnhitBytesByCategory);
      buf.writeln(
        '  Unmatched: $unmatchedFunctions fn(s), '
        '$unmatchedUnhitBytes B unhit ($unmatchedTotalBytes B total)'
        '${cats.isEmpty ? '' : ' [$cats]'}',
      );
    }
    return buf.toString().trimRight();
  }
}

/// Output of joining a [ProbeManifest] and optional hit bitmap(s) onto a
/// [RetainerGraph].
final class RetainerJoinResult {
  /// Weighted [RetainerGraph] with `totalBytes` and `unhitBytes` populated.
  final RetainerGraph graph;

  /// Attribution statistics including unmatched byte accounting.
  final JoinStats stats;

  /// Underlying [CoverageReport] computed from the manifest and hit bitmap(s).
  final CoverageReport coverageReport;

  /// Number of Wasm functions attributed to each matched graph node ID.
  final Map<int, int> matchedFunctionCountsByNode;

  /// Creates an immutable [RetainerJoinResult].
  const RetainerJoinResult({
    required this.graph,
    required this.stats,
    required this.coverageReport,
    required this.matchedFunctionCountsByNode,
  });
}

/// Joins [manifest] and optional runtime `__cov` [hitBitmaps] onto [graph]
/// member nodes, accumulating exact and normalized byte weights without
/// dropping unmatched bytes from [JoinStats].
///
/// When [hitBitmaps] is omitted or empty, every probe in [manifest] is treated
/// as unhit (`unhitBytes == totalBytes`), enabling static compiled-size
/// attribution before runtime walks are captured.
RetainerJoinResult joinProbeManifestWithRetainerGraph(
  RetainerGraph graph,
  ProbeManifest manifest, {
  Iterable<Uint8List>? hitBitmaps,
  Map<int, String>? memberFileUris,
  int maxUnmatchedSamples = 20,
}) {
  final mergedBitmap = (hitBitmaps == null || hitBitmaps.isEmpty)
      ? Uint8List(0)
      : mergeHitBitmaps(hitBitmaps);
  final coverageReport = buildCoverageReport(manifest, mergedBitmap);
  final probesByOrdinal = _groupProbesByOrdinal(manifest.probes);
  final index = _GraphMemberIndex.build(graph, memberFileUris: memberFileUris);
  final acc = _JoinAccumulator(maxUnmatchedSamples: maxUnmatchedSamples);

  for (final fn in coverageReport.functions) {
    final probes =
        probesByOrdinal[fn.definedFunctionOrdinal] ?? const <ProbeRecord>[];
    final match = index.resolve(fn, probes);
    acc.record(fn, match);
  }

  final weightedGraph = graph.withNodeWeights(
    acc.nodeWeights,
    resetMissing: true,
  );
  return RetainerJoinResult(
    graph: weightedGraph,
    stats: acc.buildStats(),
    coverageReport: coverageReport,
    matchedFunctionCountsByNode: Map<int, int>.unmodifiable(
      acc.nodeMatchCounts,
    ),
  );
}

final class _MatchOutcome {
  final int? nodeId;
  final JoinMatchKind kind;
  final String? unmatchedCategory;

  const _MatchOutcome.matched(int this.nodeId, this.kind)
    : unmatchedCategory = null;

  const _MatchOutcome.unmatched(String this.unmatchedCategory)
    : nodeId = null,
      kind = JoinMatchKind.unmatched;
}

final class _JoinAccumulator {
  final int maxUnmatchedSamples;
  final Map<int, ({int totalBytes, int unhitBytes})> nodeWeights = {};
  final Map<int, int> nodeMatchCounts = {};
  final Map<String, int> unmatchedBytesByCategory = {};
  final Map<String, int> unmatchedUnhitBytesByCategory = {};
  final List<UnmatchedFunctionInfo> unmatched = [];

  int totalFunctions = 0;
  int matchedFunctions = 0;
  int exactMatches = 0;
  int normalizedMatches = 0;
  int fallbackMatches = 0;
  int totalBytes = 0;
  int matchedTotalBytes = 0;
  int totalUnhitBytes = 0;
  int matchedUnhitBytes = 0;

  _JoinAccumulator({required this.maxUnmatchedSamples});

  void record(FunctionCoverageSummary fn, _MatchOutcome outcome) {
    totalFunctions += 1;
    totalBytes += fn.totalBytes;
    totalUnhitBytes += fn.unhitBytes;

    final nodeId = outcome.nodeId;
    if (nodeId == null) {
      _recordUnmatched(fn, outcome.unmatchedCategory ?? 'unmatched_dart');
      return;
    }

    matchedFunctions += 1;
    matchedTotalBytes += fn.totalBytes;
    matchedUnhitBytes += fn.unhitBytes;
    _incrementMatchTier(outcome.kind);

    final prev = nodeWeights[nodeId];
    nodeWeights[nodeId] = (
      totalBytes: (prev?.totalBytes ?? 0) + fn.totalBytes,
      unhitBytes: (prev?.unhitBytes ?? 0) + fn.unhitBytes,
    );
    nodeMatchCounts[nodeId] = (nodeMatchCounts[nodeId] ?? 0) + 1;
  }

  void _incrementMatchTier(JoinMatchKind kind) {
    switch (kind) {
      case JoinMatchKind.exact:
        exactMatches += 1;
      case JoinMatchKind.normalized:
        normalizedMatches += 1;
      case JoinMatchKind.fallback:
        fallbackMatches += 1;
      case JoinMatchKind.unmatched:
        break;
    }
  }

  void _recordUnmatched(FunctionCoverageSummary fn, String category) {
    unmatchedBytesByCategory[category] =
        (unmatchedBytesByCategory[category] ?? 0) + fn.totalBytes;
    unmatchedUnhitBytesByCategory[category] =
        (unmatchedUnhitBytesByCategory[category] ?? 0) + fn.unhitBytes;
    unmatched.add(
      UnmatchedFunctionInfo(
        symbolName: fn.symbolName,
        fileUri: fn.fileUri,
        category: category,
        totalBytes: fn.totalBytes,
        unhitBytes: fn.unhitBytes,
      ),
    );
  }

  JoinStats buildStats() {
    unmatched.sort(_compareUnmatched);
    final top = maxUnmatchedSamples <= 0
        ? const <UnmatchedFunctionInfo>[]
        : List<UnmatchedFunctionInfo>.unmodifiable(
            unmatched.take(maxUnmatchedSamples),
          );
    return JoinStats(
      totalFunctions: totalFunctions,
      matchedFunctions: matchedFunctions,
      unmatchedFunctions: totalFunctions - matchedFunctions,
      exactMatches: exactMatches,
      normalizedMatches: normalizedMatches,
      fallbackMatches: fallbackMatches,
      totalBytes: totalBytes,
      matchedTotalBytes: matchedTotalBytes,
      unmatchedTotalBytes: totalBytes - matchedTotalBytes,
      totalUnhitBytes: totalUnhitBytes,
      matchedUnhitBytes: matchedUnhitBytes,
      unmatchedUnhitBytes: totalUnhitBytes - matchedUnhitBytes,
      unmatchedBytesByCategory: Map<String, int>.unmodifiable(
        unmatchedBytesByCategory,
      ),
      unmatchedUnhitBytesByCategory: Map<String, int>.unmodifiable(
        unmatchedUnhitBytesByCategory,
      ),
      topUnmatched: top,
    );
  }
}

final class _NormalizedUri {
  final String? libraryUri;
  final String? packageName;
  final String? libRelPath;
  final String? basename;
  final bool isSdk;
  final bool wasNormalized;

  const _NormalizedUri({
    required this.libraryUri,
    required this.packageName,
    required this.libRelPath,
    required this.basename,
    required this.isSdk,
    required this.wasNormalized,
  });
}

final class _ParsedWasmSymbol {
  final String className;
  final String memberName;
  final bool isConstructor;
  final bool wasNormalized;
  final String? overrideFileUri;

  const _ParsedWasmSymbol({
    required this.className,
    required this.memberName,
    required this.isConstructor,
    required this.wasNormalized,
    this.overrideFileUri,
  });
}

final class _GraphMemberIndex {
  final RetainerGraph graph;
  final Map<int, String> _memberFileUris;
  final Map<(String, String, String), int> _exact = {};
  final Map<(String, String, String), int> _normalized = {};
  final Map<(String, String, String), List<int>> _byRelPath = {};
  final Map<(String, String, String), List<int>> _byPackage = {};
  final Map<(String, String), List<int>> _byLibMemberOnly = {};
  final Map<(String, String), List<int>> _sdkBySymbol = {};
  final Map<(String, String), List<int>> _globalBySymbol = {};

  _GraphMemberIndex._(this.graph, this._memberFileUris);

  factory _GraphMemberIndex.build(
    RetainerGraph graph, {
    Map<int, String>? memberFileUris,
  }) {
    final index = _GraphMemberIndex._(
      graph,
      memberFileUris ?? const <int, String>{},
    );
    for (final node in graph.nodes) {
      if (node.kind == RetainerNodeKind.member) {
        index._addMemberNode(node);
      }
    }
    return index;
  }

  void _addMemberNode(RetainerNode node) {
    final rawLib = node.libraryUri ?? '';
    final cls = node.className ?? '';
    final rawMember = node.memberName ?? '';
    if (rawLib.isNotEmpty) {
      _exact.putIfAbsent((rawLib, cls, rawMember), () => node.id);
    }

    final fileUri = _memberFileUris[node.id];
    if (fileUri != null && fileUri.isNotEmpty) {
      _exact.putIfAbsent((fileUri, cls, rawMember), () => node.id);
    }

    final uriInfo = _normalizeUri(node.libraryUri);
    final fileUriInfo = (fileUri != null && fileUri != node.libraryUri)
        ? _normalizeUri(fileUri)
        : null;
    final memberForms = _canonicalMemberForms(cls, rawMember);
    for (final form in memberForms) {
      _indexMemberForm(node.id, uriInfo, cls, form);
      if (fileUriInfo != null) {
        _indexAlternateUri(node.id, fileUriInfo, cls, form);
      }
    }
  }

  void _indexAlternateUri(
    int nodeId,
    _NormalizedUri uriInfo,
    String cls,
    String memberForm,
  ) {
    final normLib = uriInfo.libraryUri;
    if (normLib != null) {
      _normalized.putIfAbsent((normLib, cls, memberForm), () => nodeId);
      _appendUnique(_byLibMemberOnly, (normLib, memberForm), nodeId);
    }
    final relPath = uriInfo.libRelPath;
    if (relPath != null) {
      _appendUnique(_byRelPath, (relPath, cls, memberForm), nodeId);
    }
    final pkg = uriInfo.packageName;
    if (pkg != null) {
      _appendUnique(_byPackage, (pkg, cls, memberForm), nodeId);
    }
  }

  void _indexMemberForm(
    int nodeId,
    _NormalizedUri uriInfo,
    String cls,
    String memberForm,
  ) {
    final normLib = uriInfo.libraryUri;
    if (normLib != null) {
      _normalized.putIfAbsent((normLib, cls, memberForm), () => nodeId);
      _appendUnique(_byLibMemberOnly, (normLib, memberForm), nodeId);
    }
    final relPath = uriInfo.libRelPath;
    if (relPath != null) {
      _appendUnique(_byRelPath, (relPath, cls, memberForm), nodeId);
    }
    final pkg = uriInfo.packageName;
    if (pkg != null) {
      _appendUnique(_byPackage, (pkg, cls, memberForm), nodeId);
    }
    if (uriInfo.isSdk) {
      _appendUnique(_sdkBySymbol, (cls, memberForm), nodeId);
    }
    _appendUnique(_globalBySymbol, (cls, memberForm), nodeId);
  }

  _MatchOutcome resolve(
    FunctionCoverageSummary fn,
    List<ProbeRecord> fnProbes,
  ) {
    final stubCategory = _classifySyntheticStub(fn.symbolName);
    if (stubCategory != null) {
      return _MatchOutcome.unmatched(stubCategory);
    }

    final parsed = _parseWasmSymbol(fn.symbolName, fnProbes);
    if (parsed == null) {
      return _MatchOutcome.unmatched(
        _unmatchedCategoryFor(fn.symbolName, fn.fileUri),
      );
    }

    final effectiveRawUri = parsed.overrideFileUri ?? fn.fileUri;
    final uriInfo = _normalizeUri(effectiveRawUri);

    final exactId = _tryExactMatch(effectiveRawUri, parsed);
    if (exactId != null) {
      return _MatchOutcome.matched(exactId, JoinMatchKind.exact);
    }

    final candidates = _buildSymbolCandidates(parsed);
    final normalizedId = _tryNormalizedMatch(uriInfo, candidates);
    if (normalizedId != null) {
      return _MatchOutcome.matched(normalizedId, JoinMatchKind.normalized);
    }

    final fallbackId = _tryFallbackMatch(uriInfo, candidates);
    if (fallbackId != null) {
      return _MatchOutcome.matched(fallbackId, JoinMatchKind.fallback);
    }

    return _MatchOutcome.unmatched(
      _unmatchedCategoryFor(fn.symbolName, effectiveRawUri),
    );
  }

  int? _tryExactMatch(String? rawUri, _ParsedWasmSymbol parsed) {
    if (rawUri == null || rawUri.isEmpty || parsed.wasNormalized) return null;
    return _exact[(rawUri, parsed.className, parsed.memberName)];
  }

  int? _tryNormalizedMatch(
    _NormalizedUri uriInfo,
    List<(String, String)> candidates,
  ) {
    final normLib = uriInfo.libraryUri;
    if (normLib != null) {
      final hit = _firstExactCandidate(_normalized, normLib, candidates);
      if (hit != null) return hit;
    }
    final relPath = uriInfo.libRelPath;
    if (relPath != null) {
      return _firstScopedCandidate(_byRelPath, relPath, candidates, uriInfo);
    }
    return null;
  }

  int? _tryFallbackMatch(
    _NormalizedUri uriInfo,
    List<(String, String)> candidates,
  ) {
    final pkg = uriInfo.packageName;
    if (pkg != null) {
      final hit = _firstScopedCandidate(_byPackage, pkg, candidates, uriInfo);
      if (hit != null) return hit;
    }
    final libMemberHit = _firstLibMemberOnly(uriInfo, candidates);
    if (libMemberHit != null) return libMemberHit;
    if (uriInfo.isSdk) {
      final hit = _firstSymbolCandidate(_sdkBySymbol, candidates, uriInfo);
      if (hit != null) return hit;
    }
    final allowTopLevel = uriInfo.libraryUri == null;
    return _firstSymbolCandidate(
      _globalBySymbol,
      candidates,
      uriInfo,
      requireClass: !allowTopLevel,
    );
  }

  int? _firstLibMemberOnly(
    _NormalizedUri uriInfo,
    List<(String, String)> candidates,
  ) {
    final normLib = uriInfo.libraryUri;
    if (normLib == null) return null;
    for (final (cls, member) in candidates) {
      if (cls.isNotEmpty || member.isEmpty) continue;
      final hit = _pickUnique(_byLibMemberOnly[(normLib, member)], uriInfo);
      if (hit != null) return hit;
    }
    return null;
  }

  int? _firstExactCandidate(
    Map<(String, String, String), int> table,
    String scope,
    List<(String, String)> candidates,
  ) {
    for (final (cls, member) in candidates) {
      final hit = table[(scope, cls, member)];
      if (hit != null) return hit;
    }
    return null;
  }

  int? _firstScopedCandidate(
    Map<(String, String, String), List<int>> table,
    String scope,
    List<(String, String)> candidates,
    _NormalizedUri uriInfo,
  ) {
    for (final (cls, member) in candidates) {
      final hit = _pickUnique(table[(scope, cls, member)], uriInfo);
      if (hit != null) return hit;
    }
    return null;
  }

  int? _firstSymbolCandidate(
    Map<(String, String), List<int>> table,
    List<(String, String)> candidates,
    _NormalizedUri uriInfo, {
    bool requireClass = false,
  }) {
    for (final (cls, member) in candidates) {
      if (requireClass && cls.isEmpty) continue;
      final hit = _pickUnique(table[(cls, member)], uriInfo);
      if (hit != null) return hit;
    }
    return null;
  }

  int? _pickUnique(List<int>? nodeIds, _NormalizedUri uriInfo) {
    if (nodeIds == null || nodeIds.isEmpty) return null;
    if (nodeIds.length == 1) return nodeIds.single;

    final basename = uriInfo.basename;
    if (basename == null) return null;
    final matching = <int>[];
    for (final id in nodeIds) {
      if (_nodeHasBasename(id, basename)) {
        matching.add(id);
      }
    }
    return matching.length == 1 ? matching.single : null;
  }

  bool _nodeHasBasename(int id, String basename) {
    final lib = graph.nodes[id].libraryUri;
    if (lib != null && _uriBasename(lib) == basename) return true;
    final fileUri = _memberFileUris[id];
    return fileUri != null && _uriBasename(fileUri) == basename;
  }
}

void _appendUnique<K>(Map<K, List<int>> table, K key, int value) {
  final list = table[key] ??= <int>[];
  if (!list.contains(value)) list.add(value);
}

const String _defaultCtorToken = '<ctor>';

final RegExp _wasmFnSuffixPattern = RegExp(r' \(wasm-function\[\d+\]\)$');
final RegExp _callShapeSuffixPattern = RegExp(
  r' \((?:Method|Getter|Setter)CallShape\(.*\)\)$',
);
final RegExp _pubCacheVersionPattern = RegExp(r'^([a-zA-Z0-9_]+)-\d+\.\d+.*$');
final RegExp _numericDisambigPattern = RegExp(r'^(.+)_\d+$');
final RegExp _closureWrapperUriPattern = RegExp(
  r'^closure wrapper at (.+):\d+:\d+',
);

const List<String> _wasmSymbolSuffixes = [
  ' dynamic call entry',
  ' trampoline',
  ' inner',
  ' tear-off',
  ' (checked entry)',
  ' (unchecked entry)',
  ' (body)',
  ' (initializer)',
  ' (constructor body)',
  ' field initializer',
  ' implicit getter',
  ' implicit setter',
];

String? _classifySyntheticStub(String symbolName) {
  if (symbolName.startsWith('#dummy function') ||
      symbolName.startsWith('Invocation creator ') ||
      symbolName.startsWith('instantiation ') ||
      symbolName.contains(' (polymorphic dispatcher)')) {
    return 'runtime_stub';
  }
  if (symbolName.startsWith('Dynamic dispatcher ')) {
    return 'dynamic_dispatcher';
  }
  if (symbolName.startsWith('<obj> is ')) {
    return 'type_check_stub';
  }
  return null;
}

String _unmatchedCategoryFor(String symbolName, String? effectiveRawUri) {
  if (symbolName.startsWith('closure wrapper at ')) return 'closure_wrapper';
  if (symbolName.startsWith('wasm-function[')) return 'unmapped_wasm';
  return effectiveRawUri == null ? 'unmapped_dart' : 'unmatched_dart';
}

_ParsedWasmSymbol? _parseWasmSymbol(
  String rawSymbol,
  List<ProbeRecord> fnProbes,
) {
  if (rawSymbol.startsWith('closure wrapper at ')) {
    return _recoverClosureWrapper(rawSymbol, fnProbes);
  }
  if (rawSymbol.startsWith('wasm-function[')) {
    return _recoverUnmappedWasmFunction(fnProbes);
  }

  var text = rawSymbol.trim();
  var normalized = false;

  final closureIdx = text.indexOf(' closure ');
  if (closureIdx > 0) {
    text = text.substring(0, closureIdx);
    normalized = true;
  }

  final (stripped, didStrip) = _stripKnownSuffixes(text);
  text = stripped;
  normalized = normalized || didStrip;

  var isConstructor = false;
  if (text.startsWith('new ')) {
    text = text.substring(4);
    isConstructor = true;
    normalized = true;
  }
  if (text.endsWith('.')) {
    text = text.substring(0, text.length - 1);
    isConstructor = true;
    normalized = true;
  }
  if (text.isEmpty) return null;

  return _splitParsedSymbol(
    text,
    isConstructor: isConstructor,
    wasNormalized: normalized,
  );
}

_ParsedWasmSymbol? _recoverClosureWrapper(
  String rawSymbol,
  List<ProbeRecord> fnProbes,
) {
  final match = _closureWrapperUriPattern.firstMatch(rawSymbol);
  final wrapperUri = match?.group(1);
  final recovered = _findSourceSymbolForUri(fnProbes, wrapperUri);
  if (recovered == null) return null;
  return _splitParsedSymbol(
    recovered,
    isConstructor: false,
    wasNormalized: true,
    overrideFileUri: wrapperUri,
  );
}

_ParsedWasmSymbol? _recoverUnmappedWasmFunction(List<ProbeRecord> fnProbes) {
  final recovered = _findSourceSymbolForUri(fnProbes, null);
  if (recovered == null) return null;
  return _splitParsedSymbol(
    recovered,
    isConstructor: false,
    wasNormalized: true,
  );
}

String? _findSourceSymbolForUri(List<ProbeRecord> probes, String? targetUri) {
  String? fallback;
  for (final probe in probes) {
    final sym = probe.sourceSymbolName;
    if (sym == null || sym.isEmpty || _isRuntimeCheckHelper(sym)) continue;
    if (targetUri != null && probe.fileUri == targetUri) {
      return sym;
    }
    fallback ??= sym;
  }
  return targetUri == null ? fallback : null;
}

bool _isRuntimeCheckHelper(String symbol) =>
    symbol == '_isSubtype' ||
    symbol == '_asSubtype' ||
    symbol == '_checkInstance';

(String, bool) _stripKnownSuffixes(String input) {
  var text = input;
  var changed = false;

  if (_wasmFnSuffixPattern.hasMatch(text)) {
    text = text.replaceFirst(_wasmFnSuffixPattern, '');
    changed = true;
  }

  var loop = true;
  while (loop) {
    loop = false;
    for (final suffix in _wasmSymbolSuffixes) {
      if (text.endsWith(suffix)) {
        text = text.substring(0, text.length - suffix.length);
        changed = true;
        loop = true;
      }
    }
    if (_callShapeSuffixPattern.hasMatch(text)) {
      text = text.replaceFirst(_callShapeSuffixPattern, '');
      changed = true;
      loop = true;
    }
  }
  return (text.trim(), changed);
}

_ParsedWasmSymbol _splitParsedSymbol(
  String clean, {
  required bool isConstructor,
  required bool wasNormalized,
  String? overrideFileUri,
}) {
  final dot = clean.indexOf('.');
  if (dot > 0 && !clean.substring(0, dot).contains(' ')) {
    final cls = clean.substring(0, dot);
    final member = clean.substring(dot + 1);
    return _ParsedWasmSymbol(
      className: cls,
      memberName: member,
      isConstructor: isConstructor,
      wasNormalized: wasNormalized,
      overrideFileUri: overrideFileUri,
    );
  }
  if (isConstructor) {
    return _ParsedWasmSymbol(
      className: clean,
      memberName: '',
      isConstructor: true,
      wasNormalized: true,
      overrideFileUri: overrideFileUri,
    );
  }
  return _ParsedWasmSymbol(
    className: '',
    memberName: clean,
    isConstructor: false,
    wasNormalized: wasNormalized,
    overrideFileUri: overrideFileUri,
  );
}

List<(String, String)> _buildSymbolCandidates(_ParsedWasmSymbol parsed) {
  final results = <(String, String)>[];
  void addUnique(String cls, String member) {
    final pair = (cls, member);
    if (!results.contains(pair)) results.add(pair);
  }

  for (final form in _canonicalMemberForms(
    parsed.className,
    parsed.memberName,
  )) {
    addUnique(parsed.className, form);
  }

  // `dart2wasm` emits unnamed constructors as a bare class name (e.g.
  // `ThemeData`) or `new ThemeData`. Try both top-level and default ctor keys.
  if (parsed.className.isEmpty && parsed.memberName.isNotEmpty) {
    addUnique(parsed.memberName, _defaultCtorToken);
    addUnique(parsed.memberName, '');
  }
  if (parsed.isConstructor && parsed.memberName.isEmpty) {
    addUnique(parsed.className, _defaultCtorToken);
  }

  // Binaryen / `dart2wasm` name deduplication may append `_<digits>` (for
  // example `_CheckboxPainter.paint_16744`). Try stripped forms only after
  // unmodified candidates.
  final stripped = _stripNumericDisambiguation(parsed.memberName);
  if (stripped != null) {
    for (final form in _canonicalMemberForms(parsed.className, stripped)) {
      addUnique(parsed.className, form);
    }
    if (parsed.className.isEmpty) {
      addUnique(stripped, _defaultCtorToken);
    }
  }
  return results;
}

String? _stripNumericDisambiguation(String memberName) {
  final match = _numericDisambigPattern.firstMatch(memberName);
  final base = match?.group(1);
  return (base != null && base.isNotEmpty) ? base : null;
}

List<String> _canonicalMemberForms(String cls, String rawMember) {
  final forms = <String>[];
  void add(String value) {
    if (!forms.contains(value)) forms.add(value);
  }

  var clean = rawMember.trim();
  final qual = clean.lastIndexOf('::');
  if (qual != -1) {
    clean = clean.substring(qual + 2);
  }
  if (clean.startsWith('set:')) {
    clean = '${clean.substring(4)}=';
  } else if (clean.startsWith('set ')) {
    clean = '${clean.substring(4)}=';
  } else if (clean.startsWith('get:')) {
    clean = clean.substring(4);
  }

  if (cls.isNotEmpty &&
      (clean.isEmpty || clean == 'new' || clean == cls || clean == '<ctor>')) {
    add(_defaultCtorToken);
    add('');
    add('new');
    return forms;
  }

  add(clean);
  if (clean.endsWith('=') &&
      clean.length > 1 &&
      !_isComparisonOperator(clean)) {
    add(clean.substring(0, clean.length - 1));
  }
  return forms;
}

bool _isComparisonOperator(String name) =>
    name == '==' || name == '<=' || name == '>=' || name == '[]=';

_NormalizedUri _normalizeUri(String? rawUri) {
  if (rawUri == null || rawUri.isEmpty) {
    return const _NormalizedUri(
      libraryUri: null,
      packageName: null,
      libRelPath: null,
      basename: null,
      isSdk: false,
      wasNormalized: false,
    );
  }

  if (rawUri.startsWith('package:')) {
    final relIdx = rawUri.indexOf('/', 8);
    final relPath = relIdx == -1 ? null : rawUri.substring(relIdx + 1);
    return _NormalizedUri(
      libraryUri: rawUri,
      packageName: packageNameFromUri(rawUri),
      libRelPath: relPath,
      basename: _uriBasename(rawUri),
      isSdk: false,
      wasNormalized: false,
    );
  }

  if (rawUri.startsWith('dart:')) {
    final rootLib = packageNameFromUri(rawUri);
    return _NormalizedUri(
      libraryUri: rootLib,
      packageName: rootLib,
      libRelPath: null,
      basename: _uriBasename(rawUri),
      isSdk: true,
      wasNormalized: rootLib != rawUri,
    );
  }

  if (rawUri.startsWith('org-dartlang-sdk:///')) {
    return _normalizeSdkUri(rawUri);
  }

  if (rawUri.startsWith('file://')) {
    return _normalizeFileUri(rawUri);
  }

  return _NormalizedUri(
    libraryUri: rawUri,
    packageName: packageNameFromUri(rawUri),
    libRelPath: null,
    basename: _uriBasename(rawUri),
    isSdk: false,
    wasNormalized: false,
  );
}

_NormalizedUri _normalizeSdkUri(String rawUri) {
  var path = rawUri.substring('org-dartlang-sdk:///'.length);
  if (path.startsWith('dart-sdk/')) {
    path = path.substring('dart-sdk/'.length);
  } else if (path.startsWith('sdk/')) {
    path = path.substring('sdk/'.length);
  }
  if (path.startsWith('lib/')) {
    path = path.substring('lib/'.length);
  }
  final slash = path.indexOf('/');
  final firstSeg = slash == -1 ? path : path.substring(0, slash);
  final dartLib = firstSeg == 'internal' ? 'dart:_internal' : 'dart:$firstSeg';
  return _NormalizedUri(
    libraryUri: dartLib,
    packageName: dartLib,
    libRelPath: null,
    basename: _uriBasename(rawUri),
    isSdk: true,
    wasNormalized: true,
  );
}

_NormalizedUri _normalizeFileUri(String rawUri) {
  final parsed = Uri.tryParse(rawUri);
  final path = parsed?.path ?? rawUri.substring('file://'.length);
  final libIdx = path.lastIndexOf('/lib/');
  if (libIdx <= 0) {
    return _NormalizedUri(
      libraryUri: rawUri,
      packageName: packageNameFromUri(rawUri),
      libRelPath: null,
      basename: _uriBasename(path),
      isSdk: false,
      wasNormalized: false,
    );
  }

  final beforeLib = path.substring(0, libIdx);
  final afterLib = path.substring(libIdx + '/lib/'.length);
  final prevSlash = beforeLib.lastIndexOf('/');
  final rawDir = prevSlash == -1
      ? beforeLib
      : beforeLib.substring(prevSlash + 1);
  final pkgName = _stripPubCacheVersion(rawDir);
  final packageUri = 'package:$pkgName/$afterLib';

  return _NormalizedUri(
    libraryUri: packageUri,
    packageName: 'package:$pkgName',
    libRelPath: afterLib,
    basename: _uriBasename(afterLib),
    isSdk: false,
    wasNormalized: true,
  );
}

String _stripPubCacheVersion(String dirName) {
  final match = _pubCacheVersionPattern.firstMatch(dirName);
  return match?.group(1) ?? dirName;
}

String? _uriBasename(String uri) {
  final slash = uri.lastIndexOf('/');
  final base = slash == -1 ? uri : uri.substring(slash + 1);
  return base.isEmpty ? null : base;
}

Map<int, List<ProbeRecord>> _groupProbesByOrdinal(List<ProbeRecord> probes) {
  final grouped = <int, List<ProbeRecord>>{};
  for (final probe in probes) {
    (grouped[probe.definedFunctionOrdinal] ??= <ProbeRecord>[]).add(probe);
  }
  return grouped;
}

int _compareUnmatched(UnmatchedFunctionInfo a, UnmatchedFunctionInfo b) {
  final byUnhit = b.unhitBytes.compareTo(a.unhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.totalBytes.compareTo(a.totalBytes);
  if (byTotal != 0) return byTotal;
  return a.symbolName.compareTo(b.symbolName);
}

String _formatCategoryBreakdown(Map<String, int> byCategory) {
  if (byCategory.isEmpty) return '';
  final entries = byCategory.entries.toList()
    ..sort((a, b) => b.value.compareTo(a.value));
  return entries.map((e) => '${e.key}: ${e.value} B').join(', ');
}
