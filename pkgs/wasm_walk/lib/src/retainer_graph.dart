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

/// Structural role of a node in a post-TFA AND-OR retainer graph.
///
/// Nodes of kind [root], [member], [classAlloc], and [selector] use **OR**
/// reachability semantics (reachable if root or if at least one incoming active
/// edge comes from a reachable predecessor). Nodes of kind [andGate] use
/// **AND** semantics (reachable iff they have at least one incoming edge and
/// every incoming edge is active with a reachable predecessor).
enum RetainerNodeKind {
  /// Synthetic root or program entry point (`main`, exported symbols).
  root('root'),

  /// Dart procedure, constructor, getter, setter, or field.
  member('member'),

  /// Allocation witness node `Alloc(C)` for a concrete Dart class.
  classAlloc('class_alloc'),

  /// Virtual or dynamic dispatch selector token `Selector(.name)`.
  selector('selector'),

  /// Conjunction gate (for example `Alloc(C) AND Selector(.foo) -> C.foo`).
  andGate('and_gate');

  /// Stable wire name used in JSON serialization.
  final String wireName;

  const RetainerNodeKind(this.wireName);

  /// Parses [wire] back into a [RetainerNodeKind].
  static RetainerNodeKind fromWire(String wire) {
    for (final kind in values) {
      if (kind.wireName == wire) return kind;
    }
    throw FormatException('Unknown RetainerNodeKind wire value: "$wire".');
  }
}

/// Semantic kind of a directed retention edge in a [RetainerGraph].
enum RetainerEdgeKind {
  /// Direct static or TFA-devirtualized call edge.
  directCall('direct_call'),

  /// Instantiation of a class (constructor call or const object creation).
  allocation('allocation'),

  /// Interface or dynamic call targeting a dispatch selector node.
  selectorCall('selector_call'),

  /// Compiler virtual-dispatch plumbing edge connecting `Alloc(C)`,
  /// `Selector(.foo)`, an [RetainerNodeKind.andGate], and target `C.foo`.
  dispatchTarget('dispatch_target'),

  /// Field initializer or static/instance field read edge.
  fieldInit('field_init'),

  /// Default parameter value reference edge.
  defaultParam('default_param'),

  /// Constant literal, tear-off, or evaluated constant reference edge.
  constRef('const_ref'),

  /// Platform-conditioned branch edge (for example `TargetPlatform` switch).
  platformBranch('platform_branch'),

  /// Root-to-entry-point edge (`main`, `@pragma('wasm:export')`, etc.).
  entryPoint('entry_point'),

  /// Runtime type test, cast, or type-literal retention edge.
  typeRef('type_ref');

  /// Stable wire name used in JSON serialization.
  final String wireName;

  const RetainerEdgeKind(this.wireName);

  /// Parses [wire] back into a [RetainerEdgeKind].
  static RetainerEdgeKind fromWire(String wire) {
    for (final kind in values) {
      if (kind.wireName == wire) return kind;
    }
    throw FormatException('Unknown RetainerEdgeKind wire value: "$wire".');
  }
}

/// Extracts a normalized package identifier from a Dart library URI.
///
/// Examples:
/// - `package:flutter/src/material/theme.dart` -> `package:flutter`
/// - `dart:ui/painting.dart` -> `dart:ui`
/// - `org-dartlang-app:///lib/main.dart` -> `<app>`
String? packageNameFromUri(String? libraryUri) {
  if (libraryUri == null || libraryUri.isEmpty) return null;
  if (libraryUri.startsWith('package:')) {
    final slash = libraryUri.indexOf('/', 8);
    return slash == -1 ? libraryUri : libraryUri.substring(0, slash);
  }
  if (libraryUri.startsWith('dart:')) {
    final slash = libraryUri.indexOf('/', 5);
    return slash == -1 ? libraryUri : libraryUri.substring(0, slash);
  }
  if (libraryUri.startsWith('org-dartlang-app:') ||
      libraryUri.startsWith('file:')) {
    return '<app>';
  }
  final slash = libraryUri.indexOf('/');
  return slash == -1 ? libraryUri : libraryUri.substring(0, slash);
}

/// Returns `true` when [fromUri] and [toUri] resolve to distinct packages.
bool isCrossPackageUris(String? fromUri, String? toUri) {
  final fromPkg = packageNameFromUri(fromUri);
  final toPkg = packageNameFromUri(toUri);
  return fromPkg != null && toPkg != null && fromPkg != toPkg;
}

/// Immutable node in an integer-indexed [RetainerGraph].
final class RetainerNode {
  /// Contiguous zero-based node index (`graph.nodes[id].id == id`).
  final int id;

  /// Structural node kind determining OR vs. AND reachability semantics.
  final RetainerNodeKind kind;

  /// Unique canonical identifier within the owning [RetainerGraph].
  final String key;

  /// Enclosing Dart library URI, if applicable.
  final String? libraryUri;

  /// Enclosing or allocated Dart class name, if applicable.
  final String? className;

  /// Dart member or selector name, if applicable.
  final String? memberName;

  /// Total compiled Wasm code bytes attributed to this node.
  final int totalBytes;

  /// Zero-hit (cold) Wasm code bytes attributed to this node.
  final int unhitBytes;

  /// Creates an immutable [RetainerNode].
  const RetainerNode({
    required this.id,
    required this.kind,
    required this.key,
    this.libraryUri,
    this.className,
    this.memberName,
    this.totalBytes = 0,
    this.unhitBytes = 0,
  });

  /// Whether this node is unconditionally reachable as a graph root.
  bool get isRoot => kind == RetainerNodeKind.root;

  /// Whether this node requires all incoming edges to be satisfied.
  bool get isAndGate => kind == RetainerNodeKind.andGate;

  /// Normalized package name derived from [libraryUri], if any.
  String? get packageName => packageNameFromUri(libraryUri);

  /// Concise human-readable label for CLI tables and witness output.
  String get displayLabel => switch (kind) {
    RetainerNodeKind.member => _formatMemberLabel(className, memberName, key),
    RetainerNodeKind.classAlloc =>
      className == null ? key : 'Alloc($className)',
    RetainerNodeKind.selector =>
      memberName == null ? key : 'Selector($memberName)',
    RetainerNodeKind.root || RetainerNodeKind.andGate => key,
  };

  /// Package-qualified label disambiguating identical symbols across packages
  /// (for example `material_ui:Theme.of` vs. `flutter:Theme.of`).
  ///
  /// Returns [displayLabel] unchanged when [packageName] is `null` or when
  /// [displayLabel] is already prefixed with the package identifier.
  String get qualifiedLabel {
    final label = displayLabel;
    final pkg = packageName;
    if (pkg == null) return label;
    final shortPkg = pkg.startsWith('package:') ? pkg.substring(8) : pkg;
    if (label.startsWith('$shortPkg:') || label.startsWith('$pkg:')) {
      return label;
    }
    return '$shortPkg:$label';
  }

  /// Returns `true` when any identifier field on this node (`key`,
  /// `libraryUri`, `className`, `memberName`, or `qualifiedLabel`, which
  /// subsumes `displayLabel`) contains the pre-lowercased [needle].
  bool matchesLowercase(String needle) =>
      key.toLowerCase().contains(needle) ||
      (libraryUri?.toLowerCase().contains(needle) ?? false) ||
      (className?.toLowerCase().contains(needle) ?? false) ||
      (memberName?.toLowerCase().contains(needle) ?? false) ||
      qualifiedLabel.toLowerCase().contains(needle);

  /// Returns a copy of this node with updated byte weights.
  RetainerNode copyWithWeights({int? totalBytes, int? unhitBytes}) =>
      RetainerNode(
        id: id,
        kind: kind,
        key: key,
        libraryUri: libraryUri,
        className: className,
        memberName: memberName,
        totalBytes: totalBytes ?? this.totalBytes,
        unhitBytes: unhitBytes ?? this.unhitBytes,
      );

  /// Serializes this node to a JSON map.
  Map<String, Object?> toJson() => {
    'id': id,
    'kind': kind.wireName,
    'key': key,
    if (libraryUri != null) 'libraryUri': libraryUri,
    if (className != null) 'className': className,
    if (memberName != null) 'memberName': memberName,
    'totalBytes': totalBytes,
    'unhitBytes': unhitBytes,
  };
}

/// Immutable directed edge in an integer-indexed [RetainerGraph].
final class RetainerEdge {
  /// Contiguous zero-based edge index (`graph.edges[id].id == id`).
  final int id;

  /// Source node ID.
  final int from;

  /// Destination node ID.
  final int to;

  /// Semantic category of this retention edge.
  final RetainerEdgeKind kind;

  /// Whether this edge crosses a Dart package boundary.
  final bool isCrossPackage;

  /// Optional source location (`uri:line` or similar) where the edge arises.
  final String? sourceLocation;

  /// Creates an immutable [RetainerEdge].
  const RetainerEdge({
    required this.id,
    required this.from,
    required this.to,
    required this.kind,
    this.isCrossPackage = false,
    this.sourceLocation,
  });

  /// Serializes this edge to a JSON map.
  Map<String, Object?> toJson() => {
    'id': id,
    'from': from,
    'to': to,
    'kind': kind.wireName,
    'isCrossPackage': isCrossPackage,
    if (sourceLocation != null) 'sourceLocation': sourceLocation,
  };
}

/// Predicate over a `(graph, edge)` pair deciding whether an edge may be cut.
typedef EdgeCutPredicate =
    bool Function(RetainerGraph graph, RetainerEdge edge);

/// Policy controlling which edges are eligible candidates in cut-set and
/// single-cut ranking queries.
final class CutPolicy {
  /// Human-readable preset or custom policy name.
  final String name;

  /// Optional custom predicate evaluated after built-in structural filters.
  final EdgeCutPredicate? predicate;

  /// Excludes edges originating at [RetainerNodeKind.root] nodes.
  final bool excludeRootOutgoing;

  /// Excludes compiler [RetainerEdgeKind.dispatchTarget] plumbing edges.
  final bool excludeDispatchPlumbing;

  /// Excludes edges whose both endpoints lie inside the target cluster.
  final bool excludeTargetInternal;

  /// Restricts cuttable edges to cross-package edges only.
  final bool requireCrossPackage;

  /// Edge kinds unconditionally excluded from cuts.
  final Set<RetainerEdgeKind> excludedKinds;

  /// When non-null, only edges whose kind is in this set are cuttable.
  final Set<RetainerEdgeKind>? includedKinds;

  /// Node IDs whose outgoing edges cannot be cut.
  final Set<int> excludedFromNodes;

  /// Node IDs whose incoming edges cannot be cut.
  final Set<int> excludedToNodes;

  /// Specific edge IDs excluded from cuts.
  final Set<int> excludedEdgeIds;

  /// Creates a customizable [CutPolicy].
  const CutPolicy({
    this.name = 'custom',
    this.predicate,
    this.excludeRootOutgoing = true,
    this.excludeDispatchPlumbing = true,
    this.excludeTargetInternal = true,
    this.requireCrossPackage = false,
    this.excludedKinds = const {RetainerEdgeKind.entryPoint},
    this.includedKinds,
    this.excludedFromNodes = const {},
    this.excludedToNodes = const {},
    this.excludedEdgeIds = const {},
  });

  /// Default actionable boundary policy: excludes synthetic root-outgoing
  /// edges, `entryPoint` edges, `dispatchTarget` plumbing edges, and edges
  /// internal to the target sink cluster.
  static const CutPolicy boundary = CutPolicy(name: 'boundary');

  /// Alias for [boundary].
  static const CutPolicy defaultPolicy = boundary;

  /// Cross-package policy: same structural exclusions as [boundary], restricted
  /// strictly to edges with [RetainerEdge.isCrossPackage] set.
  static const CutPolicy crossPackage = CutPolicy(
    name: 'cross-package',
    requireCrossPackage: true,
  );

  /// Unrestricted policy permitting any edge in the graph to be cut.
  static const CutPolicy allCuttable = CutPolicy(
    name: 'all',
    excludeRootOutgoing: false,
    excludeDispatchPlumbing: false,
    excludeTargetInternal: false,
    excludedKinds: {},
  );

  /// Parses a CLI preset name (`boundary`, `cross-package`, `all`) into a
  /// [CutPolicy].
  static CutPolicy fromName(String name) => switch (name.trim().toLowerCase()) {
    'boundary' || 'default' => boundary,
    'cross-package' || 'cross_package' || 'crosspackage' => crossPackage,
    'all' || 'all-cuttable' || 'all_cuttable' || 'allcuttable' => allCuttable,
    _ => throw FormatException(
      'Unknown cut policy "$name". Expected one of: '
      'boundary, cross-package, all.',
    ),
  };

  /// Returns a derived [CutPolicy] with selective overrides.
  CutPolicy copyWith({
    String? name,
    EdgeCutPredicate? predicate,
    bool? excludeRootOutgoing,
    bool? excludeDispatchPlumbing,
    bool? excludeTargetInternal,
    bool? requireCrossPackage,
    Set<RetainerEdgeKind>? excludedKinds,
    Set<RetainerEdgeKind>? includedKinds,
    Set<int>? excludedFromNodes,
    Set<int>? excludedToNodes,
    Set<int>? excludedEdgeIds,
  }) => CutPolicy(
    name: name ?? this.name,
    predicate: predicate ?? this.predicate,
    excludeRootOutgoing: excludeRootOutgoing ?? this.excludeRootOutgoing,
    excludeDispatchPlumbing:
        excludeDispatchPlumbing ?? this.excludeDispatchPlumbing,
    excludeTargetInternal: excludeTargetInternal ?? this.excludeTargetInternal,
    requireCrossPackage: requireCrossPackage ?? this.requireCrossPackage,
    excludedKinds: excludedKinds ?? this.excludedKinds,
    includedKinds: includedKinds ?? this.includedKinds,
    excludedFromNodes: excludedFromNodes ?? this.excludedFromNodes,
    excludedToNodes: excludedToNodes ?? this.excludedToNodes,
    excludedEdgeIds: excludedEdgeIds ?? this.excludedEdgeIds,
  );

  /// Returns `true` when [edge] in [graph] may be cut under this policy.
  bool isCuttable(
    RetainerGraph graph,
    RetainerEdge edge, {
    Set<int> targetNodes = const {},
  }) {
    if (_excludedByEndpoint(graph, edge, targetNodes)) return false;
    if (_excludedByKind(edge)) return false;
    final custom = predicate;
    return custom == null || custom(graph, edge);
  }

  bool _excludedByEndpoint(
    RetainerGraph graph,
    RetainerEdge edge,
    Set<int> targetNodes,
  ) {
    if (excludedEdgeIds.contains(edge.id) ||
        excludedFromNodes.contains(edge.from) ||
        excludedToNodes.contains(edge.to)) {
      return true;
    }
    if (excludeRootOutgoing && graph.nodes[edge.from].isRoot) return true;
    return excludeTargetInternal &&
        targetNodes.contains(edge.from) &&
        targetNodes.contains(edge.to);
  }

  bool _excludedByKind(RetainerEdge edge) {
    if (excludeDispatchPlumbing &&
        edge.kind == RetainerEdgeKind.dispatchTarget) {
      return true;
    }
    if (requireCrossPackage && !edge.isCrossPackage) return true;
    if (excludedKinds.contains(edge.kind)) return true;
    final allowed = includedKinds;
    return allowed != null && !allowed.contains(edge.kind);
  }
}

/// Compact, immutable, integer-indexed AND-OR retainer graph backed by
/// Compressed Sparse Row (CSR) adjacency arrays for O(V + E) traversal.
final class RetainerGraph {
  /// All nodes indexed by `node.id` (`0 .. nodeCount - 1`).
  final List<RetainerNode> nodes;

  /// All directed edges indexed by `edge.id` (`0 .. edgeCount - 1`).
  final List<RetainerEdge> edges;

  /// Node IDs of all [RetainerNodeKind.root] nodes in ascending ID order.
  final List<int> rootIds;

  /// CSR start offsets into [outEdgeIds] (length `nodeCount + 1`).
  final Int32List outOffsets;

  /// Edge IDs grouped contiguously by source node ID.
  final Int32List outEdgeIds;

  /// CSR start offsets into [inEdgeIds] (length `nodeCount + 1`).
  final Int32List inOffsets;

  /// Edge IDs grouped contiguously by destination node ID.
  final Int32List inEdgeIds;

  final Map<String, int> _keyToId;

  RetainerGraph._(
    this._keyToId, {
    required this.nodes,
    required this.edges,
    required this.rootIds,
    required this.outOffsets,
    required this.outEdgeIds,
    required this.inOffsets,
    required this.inEdgeIds,
  });

  /// Builds an immutable [RetainerGraph] from validated contiguous [nodes] and
  /// [edges].
  factory RetainerGraph.fromLists({
    required List<RetainerNode> nodes,
    required List<RetainerEdge> edges,
  }) {
    final nodeList = List<RetainerNode>.unmodifiable(nodes);
    final edgeList = List<RetainerEdge>.unmodifiable(edges);
    final keyToId = _indexNodes(nodeList);
    final rootIds = List<int>.unmodifiable([
      for (final node in nodeList)
        if (node.isRoot) node.id,
    ]);
    final (outOffsets, outEdgeIds, inOffsets, inEdgeIds) = _buildCsrAdjacency(
      nodeList.length,
      edgeList,
    );
    return RetainerGraph._(
      keyToId,
      nodes: nodeList,
      edges: edgeList,
      rootIds: rootIds,
      outOffsets: outOffsets.asUnmodifiableView(),
      outEdgeIds: outEdgeIds.asUnmodifiableView(),
      inOffsets: inOffsets.asUnmodifiableView(),
      inEdgeIds: inEdgeIds.asUnmodifiableView(),
    );
  }

  /// Number of nodes in this graph.
  int get nodeCount => nodes.length;

  /// Number of edges in this graph.
  int get edgeCount => edges.length;

  /// Number of [RetainerNodeKind.andGate] nodes in this graph.
  int get andGateCount {
    var count = 0;
    for (final node in nodes) {
      if (node.isAndGate) count++;
    }
    return count;
  }

  /// Sum of [RetainerNode.totalBytes] across all nodes.
  int get totalBytes => nodes.fold<int>(0, (sum, n) => sum + n.totalBytes);

  /// Sum of [RetainerNode.unhitBytes] across all nodes.
  int get totalUnhitBytes => nodes.fold<int>(0, (sum, n) => sum + n.unhitBytes);

  /// Looks up a node by its canonical [key], or returns `null` if absent.
  RetainerNode? nodeByKey(String key) {
    final id = _keyToId[key];
    return id == null ? null : nodes[id];
  }

  /// Looks up a node ID by its canonical [key], or returns `null` if absent.
  int? nodeIdByKey(String key) => _keyToId[key];

  /// Out-degree of [nodeId].
  int outDegree(int nodeId) => outOffsets[nodeId + 1] - outOffsets[nodeId];

  /// In-degree of [nodeId].
  int inDegree(int nodeId) => inOffsets[nodeId + 1] - inOffsets[nodeId];

  /// Outgoing edges of [nodeId].
  Iterable<RetainerEdge> outgoingEdges(int nodeId) sync* {
    final start = outOffsets[nodeId];
    final end = outOffsets[nodeId + 1];
    for (var i = start; i < end; i++) {
      yield edges[outEdgeIds[i]];
    }
  }

  /// Incoming edges of [nodeId].
  Iterable<RetainerEdge> incomingEdges(int nodeId) sync* {
    final start = inOffsets[nodeId];
    final end = inOffsets[nodeId + 1];
    for (var i = start; i < end; i++) {
      yield edges[inEdgeIds[i]];
    }
  }

  /// Returns a new [RetainerGraph] sharing the same topology and CSR arrays
  /// with updated node byte weights.
  ///
  /// Nodes not present in [weights] retain their existing byte counts unless
  /// [resetMissing] is `true`, in which case they are zeroed.
  RetainerGraph withNodeWeights(
    Map<int, ({int totalBytes, int unhitBytes})> weights, {
    bool resetMissing = false,
  }) {
    for (final MapEntry(:key, :value) in weights.entries) {
      RangeError.checkValueInInterval(key, 0, nodes.length - 1, 'weights');
      _validateWeights(value.totalBytes, value.unhitBytes);
    }
    final updated = List<RetainerNode>.generate(nodes.length, (id) {
      final node = nodes[id];
      final entry = weights[id];
      if (entry != null) {
        return node.copyWithWeights(
          totalBytes: entry.totalBytes,
          unhitBytes: entry.unhitBytes,
        );
      }
      if (resetMissing && (node.totalBytes != 0 || node.unhitBytes != 0)) {
        return node.copyWithWeights(totalBytes: 0, unhitBytes: 0);
      }
      return node;
    }, growable: false);
    return RetainerGraph._(
      _keyToId,
      nodes: List<RetainerNode>.unmodifiable(updated),
      edges: edges,
      rootIds: rootIds,
      outOffsets: outOffsets,
      outEdgeIds: outEdgeIds,
      inOffsets: inOffsets,
      inEdgeIds: inEdgeIds,
    );
  }

  /// Finds all node IDs matching [pattern] (case-insensitive substring over
  /// `key`, `libraryUri`, `className`, `memberName`, and `qualifiedLabel`).
  ///
  /// Defaults to matching `member` and `classAlloc` nodes unless [kinds] is
  /// provided.
  Set<int> matchNodes(
    String pattern, {
    Set<RetainerNodeKind> kinds = const {
      RetainerNodeKind.member,
      RetainerNodeKind.classAlloc,
    },
  }) {
    final needle = pattern.trim().toLowerCase();
    if (needle.isEmpty) return const {};
    final matched = <int>{};
    for (final node in nodes) {
      if (!kinds.contains(node.kind)) continue;
      if (node.matchesLowercase(needle)) matched.add(node.id);
    }
    return matched;
  }

  /// Formats a human-readable description of [edge] using endpoint labels.
  ///
  /// When [includePackage] is `true` (default), endpoints use
  /// [RetainerNode.qualifiedLabel] so symbols from distinct packages (such as
  /// `material_ui:Theme.of` vs. `flutter:Theme.of`) do not collide.
  String describeEdge(RetainerEdge edge, {bool includePackage = true}) {
    final fromNode = nodes[edge.from];
    final toNode = nodes[edge.to];
    final fromLabel = includePackage
        ? fromNode.qualifiedLabel
        : fromNode.displayLabel;
    final toLabel = includePackage
        ? toNode.qualifiedLabel
        : toNode.displayLabel;
    final loc = edge.sourceLocation == null ? '' : ' @ ${edge.sourceLocation}';
    return '$fromLabel -[${edge.kind.wireName}]-> $toLabel$loc';
  }
}

/// Mutable builder for constructing a compact [RetainerGraph].
final class RetainerGraphBuilder {
  /// Whether identical `(from, to, kind)` edges are collapsed into one edge.
  final bool deduplicateEdges;

  final List<RetainerNode> _nodes = <RetainerNode>[];
  final List<RetainerEdge> _edges = <RetainerEdge>[];
  final Map<String, int> _keyToId = <String, int>{};
  final Map<(int, int, RetainerEdgeKind), int> _edgeIndex =
      <(int, int, RetainerEdgeKind), int>{};

  /// Creates an empty [RetainerGraphBuilder].
  RetainerGraphBuilder({this.deduplicateEdges = true});

  /// Current number of nodes registered in the builder.
  int get nodeCount => _nodes.length;

  /// Current number of edges registered in the builder.
  int get edgeCount => _edges.length;

  /// Looks up a previously interned node ID by [key], or `null` if absent.
  int? nodeIdByKey(String key) => _keyToId[key];

  /// Interns a node by [key] and returns its contiguous integer ID.
  ///
  /// If a node with [key] already exists, any previously `null` metadata fields
  /// (`libraryUri`, `className`, `memberName`) are filled in from the new call,
  /// and positive byte weights override zero weights.
  int addNode({
    required RetainerNodeKind kind,
    required String key,
    String? libraryUri,
    String? className,
    String? memberName,
    int totalBytes = 0,
    int unhitBytes = 0,
  }) {
    _validateWeights(totalBytes, unhitBytes);
    final existingId = _keyToId[key];
    if (existingId != null) {
      _mergeNodeMetadata(
        existingId,
        libraryUri: libraryUri,
        className: className,
        memberName: memberName,
        totalBytes: totalBytes,
        unhitBytes: unhitBytes,
      );
      return existingId;
    }
    final id = _nodes.length;
    _nodes.add(
      RetainerNode(
        id: id,
        kind: kind,
        key: key,
        libraryUri: libraryUri,
        className: className,
        memberName: memberName,
        totalBytes: totalBytes,
        unhitBytes: unhitBytes,
      ),
    );
    _keyToId[key] = id;
    return id;
  }

  /// Adds a directed edge from [from] to [to] and returns its integer ID.
  ///
  /// When [isCrossPackage] is omitted, it is inferred automatically via
  /// [isCrossPackageUris] on the endpoint nodes' [RetainerNode.libraryUri].
  int addEdge({
    required int from,
    required int to,
    required RetainerEdgeKind kind,
    bool? isCrossPackage,
    String? sourceLocation,
  }) {
    RangeError.checkValidIndex(from, _nodes, 'from');
    RangeError.checkValidIndex(to, _nodes, 'to');
    if (deduplicateEdges) {
      final existingId = _edgeIndex[(from, to, kind)];
      if (existingId != null) {
        _mergeEdgeLocation(existingId, sourceLocation);
        return existingId;
      }
    }
    final resolvedCrossPkg =
        isCrossPackage ??
        isCrossPackageUris(_nodes[from].libraryUri, _nodes[to].libraryUri);
    final id = _edges.length;
    _edges.add(
      RetainerEdge(
        id: id,
        from: from,
        to: to,
        kind: kind,
        isCrossPackage: resolvedCrossPkg,
        sourceLocation: sourceLocation,
      ),
    );
    if (deduplicateEdges) {
      _edgeIndex[(from, to, kind)] = id;
    }
    return id;
  }

  /// Wires a virtual/dynamic dispatch AND-hyperedge:
  /// `classAllocId AND selectorId -> gate -> targetMemberId` using
  /// [RetainerEdgeKind.dispatchTarget] edges, returning the `andGate` node ID.
  int addDispatchAndGate({
    required int classAllocId,
    required int selectorId,
    required int targetMemberId,
    String? key,
  }) {
    RangeError.checkValidIndex(classAllocId, _nodes, 'classAllocId');
    RangeError.checkValidIndex(selectorId, _nodes, 'selectorId');
    RangeError.checkValidIndex(targetMemberId, _nodes, 'targetMemberId');
    final gateKey =
        key ?? 'and::alloc#$classAllocId&sel#$selectorId->#$targetMemberId';
    final gateId = addNode(kind: RetainerNodeKind.andGate, key: gateKey);
    addEdge(
      from: classAllocId,
      to: gateId,
      kind: RetainerEdgeKind.dispatchTarget,
      isCrossPackage: false,
    );
    addEdge(
      from: selectorId,
      to: gateId,
      kind: RetainerEdgeKind.dispatchTarget,
      isCrossPackage: false,
    );
    addEdge(
      from: gateId,
      to: targetMemberId,
      kind: RetainerEdgeKind.dispatchTarget,
      isCrossPackage: false,
    );
    return gateId;
  }

  /// Finalizes and returns an immutable CSR-indexed [RetainerGraph].
  RetainerGraph build() =>
      RetainerGraph.fromLists(nodes: _nodes, edges: _edges);

  void _mergeEdgeLocation(int id, String? sourceLocation) {
    if (sourceLocation == null) return;
    final cur = _edges[id];
    if (cur.sourceLocation != null) return;
    _edges[id] = RetainerEdge(
      id: cur.id,
      from: cur.from,
      to: cur.to,
      kind: cur.kind,
      isCrossPackage: cur.isCrossPackage,
      sourceLocation: sourceLocation,
    );
  }

  void _mergeNodeMetadata(
    int id, {
    String? libraryUri,
    String? className,
    String? memberName,
    int totalBytes = 0,
    int unhitBytes = 0,
  }) {
    final cur = _nodes[id];
    final nextLib = cur.libraryUri ?? libraryUri;
    final nextCls = cur.className ?? className;
    final nextMem = cur.memberName ?? memberName;
    final keepExistingWeights = cur.totalBytes != 0 || cur.unhitBytes != 0;
    final nextTotal = keepExistingWeights ? cur.totalBytes : totalBytes;
    final nextUnhit = keepExistingWeights ? cur.unhitBytes : unhitBytes;
    if (nextLib == cur.libraryUri &&
        nextCls == cur.className &&
        nextMem == cur.memberName &&
        nextTotal == cur.totalBytes &&
        nextUnhit == cur.unhitBytes) {
      return;
    }
    _nodes[id] = RetainerNode(
      id: cur.id,
      kind: cur.kind,
      key: cur.key,
      libraryUri: nextLib,
      className: nextCls,
      memberName: nextMem,
      totalBytes: nextTotal,
      unhitBytes: nextUnhit,
    );
  }
}

String _formatMemberLabel(String? className, String? memberName, String key) {
  if (memberName == null || memberName.isEmpty) return key;
  if (className == null || className.isEmpty) return memberName;
  return '$className.$memberName';
}

void _validateWeights(int totalBytes, int unhitBytes) {
  RangeError.checkNotNegative(totalBytes, 'totalBytes');
  RangeError.checkNotNegative(unhitBytes, 'unhitBytes');
  if (unhitBytes > totalBytes) {
    throw ArgumentError.value(
      unhitBytes,
      'unhitBytes',
      'Cannot exceed totalBytes ($totalBytes).',
    );
  }
}

Map<String, int> _indexNodes(List<RetainerNode> nodes) {
  final keyToId = <String, int>{};
  for (var i = 0; i < nodes.length; i++) {
    final node = nodes[i];
    if (node.id != i) {
      throw ArgumentError.value(
        node.id,
        'nodes[$i].id',
        'Node IDs must be contiguous (expected $i).',
      );
    }
    _validateWeights(node.totalBytes, node.unhitBytes);
    if (keyToId.containsKey(node.key)) {
      throw ArgumentError.value(
        node.key,
        'nodes[$i].key',
        'Duplicate node key.',
      );
    }
    keyToId[node.key] = i;
  }
  return Map<String, int>.unmodifiable(keyToId);
}

(
  Int32List outOffsets,
  Int32List outEdgeIds,
  Int32List inOffsets,
  Int32List inEdgeIds,
)
_buildCsrAdjacency(int nodeCount, List<RetainerEdge> edges) {
  final outCounts = Int32List(nodeCount);
  final inCounts = Int32List(nodeCount);
  for (var i = 0; i < edges.length; i++) {
    final edge = edges[i];
    if (edge.id != i) {
      throw ArgumentError.value(
        edge.id,
        'edges[$i].id',
        'Edge IDs must be contiguous (expected $i).',
      );
    }
    RangeError.checkValueInInterval(edge.from, 0, nodeCount - 1, 'edge.from');
    RangeError.checkValueInInterval(edge.to, 0, nodeCount - 1, 'edge.to');
    outCounts[edge.from]++;
    inCounts[edge.to]++;
  }

  final outOffsets = computePrefixSums(outCounts);
  final inOffsets = computePrefixSums(inCounts);
  final outEdgeIds = Int32List(edges.length);
  final inEdgeIds = Int32List(edges.length);
  final outCursor = Int32List.fromList(outOffsets);
  final inCursor = Int32List.fromList(inOffsets);

  for (var i = 0; i < edges.length; i++) {
    final edge = edges[i];
    outEdgeIds[outCursor[edge.from]++] = i;
    inEdgeIds[inCursor[edge.to]++] = i;
  }
  return (outOffsets, outEdgeIds, inOffsets, inEdgeIds);
}

/// Computes CSR prefix-sum offsets of length `counts.length + 1`.
Int32List computePrefixSums(Int32List counts) {
  final offsets = Int32List(counts.length + 1);
  var sum = 0;
  for (var i = 0; i < counts.length; i++) {
    offsets[i] = sum;
    sum += counts[i];
  }
  offsets[counts.length] = sum;
  return offsets;
}
