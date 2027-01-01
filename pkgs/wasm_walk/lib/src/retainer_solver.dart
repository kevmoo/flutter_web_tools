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

import 'retainer_graph.dart';

/// Output of forward AND-OR reachability from graph roots.
final class ReachabilityResult {
  /// Byte mask (`1` = reachable, `0` = unreachable) indexed by node ID.
  final Uint8List reachableMask;

  /// Count of reachable nodes.
  final int reachableNodeCount;

  /// Sum of [RetainerNode.totalBytes] over reachable nodes.
  final int reachableTotalBytes;

  /// Sum of [RetainerNode.unhitBytes] over reachable nodes.
  final int reachableUnhitBytes;

  /// Creates a [ReachabilityResult].
  const ReachabilityResult({
    required this.reachableMask,
    required this.reachableNodeCount,
    required this.reachableTotalBytes,
    required this.reachableUnhitBytes,
  });

  /// Whether [nodeId] is reachable.
  bool isReachable(int nodeId) => reachableMask[nodeId] != 0;

  /// Materializes all reachable node IDs as a set.
  Set<int> get reachableNodeIds => {
    for (var i = 0; i < reachableMask.length; i++)
      if (reachableMask[i] != 0) i,
  };
}

/// Dominator tree and Tarjan SCC metadata on the baseline reachable subgraph.
final class DominatorResult {
  /// Immediate dominator node ID per node, or `-1` for unreachable nodes and
  /// nodes dominated directly by the synthetic super-root.
  final Int32List immediateDominator;

  /// Number of reachable nodes dominated by each node (including itself).
  final Int32List dominatedNodeCount;

  /// Sum of [RetainerNode.totalBytes] across each node's dominator subtree.
  final Int64List dominatedTotalBytes;

  /// Sum of [RetainerNode.unhitBytes] across each node's dominator subtree.
  final Int64List dominatedUnhitBytes;

  /// Zero-based Tarjan SCC ID per reachable node, or `-1` if unreachable.
  final Int32List sccOfNode;

  /// Total number of SCCs among reachable nodes.
  final int sccCount;

  /// Number of cyclic SCCs (size > 1 or containing a self-loop).
  final int nonTrivialSccCount;

  final Int32List _domTin;
  final Int32List _domTout;

  /// Creates a [DominatorResult].
  const DominatorResult._(
    this._domTin,
    this._domTout, {
    required this.immediateDominator,
    required this.dominatedNodeCount,
    required this.dominatedTotalBytes,
    required this.dominatedUnhitBytes,
    required this.sccOfNode,
    required this.sccCount,
    required this.nonTrivialSccCount,
  });

  /// Returns `true` iff [dominatorId] dominates [nodeId] in the reachable
  /// subgraph (in O(1) via dominator-tree Euler intervals).
  bool dominates(int dominatorId, int nodeId) {
    final tinDom = _domTin[dominatorId];
    final tinNode = _domTin[nodeId];
    return tinDom != 0 && tinNode >= tinDom && tinNode <= _domTout[dominatorId];
  }
}

/// Exact counterfactual impact of removing a single cuttable edge (`k = 1`).
final class SingleCutImpact {
  /// ID of the cut edge.
  final int edgeId;

  /// Number of previously reachable nodes disconnected by removing [edgeId].
  final int freedNodeCount;

  /// Exact [RetainerNode.totalBytes] freed by removing [edgeId].
  final int freedTotalBytes;

  /// Exact [RetainerNode.unhitBytes] freed by removing [edgeId].
  final int freedUnhitBytes;

  /// Number of requested target nodes freed (zero when no targets given).
  final int freedTargetCount;

  /// Number of sequential high-impact edges represented by this chain head
  /// (`1` when uncollapsed or when no downstream spine links were collapsed).
  final int collapsedChainCount;

  /// Edge ID of the deepest high-impact sink edge collapsed under this head,
  /// or `null` when [collapsedChainCount] is `1`.
  final int? chainSinkEdgeId;

  /// Package-qualified label of the destination node of [chainSinkEdgeId], or
  /// `null` when [collapsedChainCount] is `1`.
  final String? chainSinkLabel;

  /// Creates a [SingleCutImpact].
  const SingleCutImpact({
    required this.edgeId,
    required this.freedNodeCount,
    required this.freedTotalBytes,
    required this.freedUnhitBytes,
    this.freedTargetCount = 0,
    this.collapsedChainCount = 1,
    this.chainSinkEdgeId,
    this.chainSinkLabel,
  });

  /// Serializes this impact record to JSON using labels from [graph].
  Map<String, Object?> toJson(RetainerGraph graph) {
    final edge = graph.edges[edgeId];
    return {
      'edgeId': edgeId,
      'edge': _edgeSummaryJson(graph, edge),
      'freedNodeCount': freedNodeCount,
      'freedTotalBytes': freedTotalBytes,
      'freedUnhitBytes': freedUnhitBytes,
      if (freedTargetCount > 0) 'freedTargetCount': freedTargetCount,
      if (collapsedChainCount > 1) 'collapsedChainCount': collapsedChainCount,
      if (chainSinkEdgeId != null) 'chainSinkEdgeId': chainSinkEdgeId,
      if (chainSinkLabel != null) 'chainSinkLabel': chainSinkLabel,
    };
  }
}

/// Per-package byte breakdown of nodes freed by a cut.
final class PackageImpact {
  /// Normalized package name (or `<unknown>` when unattributed).
  final String packageName;

  /// Count of freed nodes attributed to [packageName].
  final int freedNodeCount;

  /// Freed [RetainerNode.totalBytes] attributed to [packageName].
  final int freedTotalBytes;

  /// Freed [RetainerNode.unhitBytes] attributed to [packageName].
  final int freedUnhitBytes;

  /// Creates a [PackageImpact].
  const PackageImpact({
    required this.packageName,
    required this.freedNodeCount,
    required this.freedTotalBytes,
    required this.freedUnhitBytes,
  });

  /// Serializes this breakdown entry to JSON.
  Map<String, Object?> toJson() => {
    'packageName': packageName,
    'freedNodeCount': freedNodeCount,
    'freedTotalBytes': freedTotalBytes,
    'freedUnhitBytes': freedUnhitBytes,
  };
}

/// Exact counterfactual result of cutting an arbitrary set of edges.
final class CounterfactualResult {
  /// Sorted IDs of edges removed in the simulation.
  final List<int> cutEdgeIds;

  /// Sorted IDs of previously reachable nodes that became unreachable.
  final List<int> freedNodeIds;

  /// Reachable node count before cutting [cutEdgeIds].
  final int baselineReachableCount;

  /// Reachable node count after cutting [cutEdgeIds].
  final int afterReachableCount;

  /// Exact [RetainerNode.totalBytes] freed across [freedNodeIds].
  final int freedTotalBytes;

  /// Exact [RetainerNode.unhitBytes] freed across [freedNodeIds].
  final int freedUnhitBytes;

  /// Freed byte breakdown grouped by package, sorted by descending cold bytes.
  final List<PackageImpact> packageBreakdown;

  /// Creates a [CounterfactualResult].
  const CounterfactualResult({
    required this.cutEdgeIds,
    required this.freedNodeIds,
    required this.baselineReachableCount,
    required this.afterReachableCount,
    required this.freedTotalBytes,
    required this.freedUnhitBytes,
    required this.packageBreakdown,
  });

  /// Number of newly unreachable nodes.
  int get freedNodeCount => freedNodeIds.length;

  /// Cold bytes freed per cut edge (`0` when [cutEdgeIds] is empty).
  double get bytesPerCut =>
      cutEdgeIds.isEmpty ? 0 : freedUnhitBytes / cutEdgeIds.length;

  /// Serializes this counterfactual report to JSON using labels from [graph].
  Map<String, Object?> toJson(RetainerGraph graph) => {
    'cutEdgeIds': cutEdgeIds,
    'cutEdges': [
      for (final id in cutEdgeIds) _edgeSummaryJson(graph, graph.edges[id]),
    ],
    'baselineReachableCount': baselineReachableCount,
    'afterReachableCount': afterReachableCount,
    'freedNodeCount': freedNodeCount,
    'freedTotalBytes': freedTotalBytes,
    'freedUnhitBytes': freedUnhitBytes,
    'bytesPerCut': bytesPerCut,
    'packageBreakdown': [for (final pkg in packageBreakdown) pkg.toJson()],
    'freedNodes': [
      for (final id in freedNodeIds)
        if (graph.nodes[id].kind == RetainerNodeKind.member)
          {
            'id': id,
            'key': graph.nodes[id].key,
            'label': graph.nodes[id].displayLabel,
            if (graph.nodes[id].libraryUri != null)
              'libraryUri': graph.nodes[id].libraryUri,
            'totalBytes': graph.nodes[id].totalBytes,
            'unhitBytes': graph.nodes[id].unhitBytes,
          },
    ],
  };
}

/// Minimal cut-set disconnecting a target node cluster, scored by exact
/// counterfactual reachability.
final class CutSetCandidate {
  /// Sorted IDs of the cut edges in this minimal cut-set.
  final List<int> cutEdgeIds;

  /// Number of nodes freed across the entire graph by applying this cut.
  final int freedNodeCount;

  /// Exact [RetainerNode.totalBytes] freed across the entire graph.
  final int freedTotalBytes;

  /// Exact [RetainerNode.unhitBytes] freed across the entire graph.
  final int freedUnhitBytes;

  /// Freed byte breakdown grouped by package.
  final List<PackageImpact> packageBreakdown;

  /// Creates a [CutSetCandidate].
  const CutSetCandidate({
    required this.cutEdgeIds,
    required this.freedNodeCount,
    required this.freedTotalBytes,
    required this.freedUnhitBytes,
    required this.packageBreakdown,
  });

  /// Number of edges in this cut-set (`k`).
  int get cutSize => cutEdgeIds.length;

  /// Cold bytes freed per cut edge.
  double get bytesPerCut =>
      cutEdgeIds.isEmpty ? 0 : freedUnhitBytes / cutEdgeIds.length;

  /// Serializes this cut-set candidate to JSON using labels from [graph].
  Map<String, Object?> toJson(RetainerGraph graph) => {
    'cutSize': cutSize,
    'cutEdgeIds': cutEdgeIds,
    'cutEdges': [
      for (final id in cutEdgeIds) _edgeSummaryJson(graph, graph.edges[id]),
    ],
    'freedNodeCount': freedNodeCount,
    'freedTotalBytes': freedTotalBytes,
    'freedUnhitBytes': freedUnhitBytes,
    'bytesPerCut': bytesPerCut,
    'packageBreakdown': [for (final pkg in packageBreakdown) pkg.toJson()],
  };
}

/// Outcome of bounded minimal cut-set search (`findMinimalCutSets`).
final class CutSearchResult {
  /// Active reachable target node IDs that the search disconnected.
  final Set<int> targetNodeIds;

  /// Minimal cut-sets sorted by ascending [CutSetCandidate.cutSize] and
  /// descending [CutSetCandidate.freedUnhitBytes].
  final List<CutSetCandidate> cutSets;

  /// `true` when none of the requested target nodes were reachable at baseline.
  final bool alreadyUnreachable;

  /// `true` when targets cannot be disconnected under the active [CutPolicy]
  /// (either a target is a root or an uncuttable-only witness reaches it).
  final bool uncuttable;

  /// `true` when the search hit `maxSearchNodes` before exhausting `maxK`.
  final bool truncated;

  /// Number of search-tree nodes explored.
  final int searchNodesVisited;

  /// Number of nodes inside the backward-reachable retainer cone `R(T)`.
  final int coneNodeCount;

  /// Number of edges inside the backward-reachable retainer cone `R(T)`.
  final int coneEdgeCount;

  /// Creates a [CutSearchResult].
  const CutSearchResult({
    required this.targetNodeIds,
    required this.cutSets,
    this.alreadyUnreachable = false,
    this.uncuttable = false,
    this.truncated = false,
    this.searchNodesVisited = 0,
    this.coneNodeCount = 0,
    this.coneEdgeCount = 0,
  });

  /// Serializes this search result to JSON using labels from [graph].
  Map<String, Object?> toJson(RetainerGraph graph) => {
    'targetNodeCount': targetNodeIds.length,
    'alreadyUnreachable': alreadyUnreachable,
    'uncuttable': uncuttable,
    'truncated': truncated,
    'searchNodesVisited': searchNodesVisited,
    'coneNodeCount': coneNodeCount,
    'coneEdgeCount': coneEdgeCount,
    'cutSets': [for (final cut in cutSets) cut.toJson(graph)],
  };
}

/// Minimal active AND-OR justification subgraph explaining why [targetNodeId]
/// is retained from graph roots.
final class RetentionWitness {
  /// Target node retained by this witness.
  final int targetNodeId;

  /// Witness nodes ordered topologically from roots to [targetNodeId].
  final List<int> nodeIds;

  /// Witness edges ordered topologically from roots to [targetNodeId].
  final List<int> edgeIds;

  /// [RetainerNodeKind.andGate] nodes participating in this witness.
  final List<int> andGateNodeIds;

  /// Creates a [RetentionWitness].
  const RetentionWitness({
    required this.targetNodeId,
    required this.nodeIds,
    required this.edgeIds,
    required this.andGateNodeIds,
  });

  /// Formats this witness as a concise human-readable retention chain.
  String format(RetainerGraph graph, {bool includePackage = true}) {
    if (edgeIds.isEmpty) {
      final node = graph.nodes[targetNodeId];
      return includePackage ? node.qualifiedLabel : node.displayLabel;
    }
    if (andGateNodeIds.isEmpty) {
      return _formatLinearChain(graph, includePackage: includePackage);
    }
    final lines = [
      for (final edgeId in edgeIds)
        graph.describeEdge(graph.edges[edgeId], includePackage: includePackage),
    ];
    return lines.join(' ; ');
  }

  /// Serializes this witness to JSON using labels from [graph].
  Map<String, Object?> toJson(RetainerGraph graph) => {
    'targetNodeId': targetNodeId,
    'targetLabel': graph.nodes[targetNodeId].displayLabel,
    'targetQualifiedLabel': graph.nodes[targetNodeId].qualifiedLabel,
    'nodeIds': nodeIds,
    'edgeIds': edgeIds,
    'andGateNodeIds': andGateNodeIds,
    'edges': [
      for (final id in edgeIds) _edgeSummaryJson(graph, graph.edges[id]),
    ],
    'formatted': format(graph),
  };

  String _formatLinearChain(
    RetainerGraph graph, {
    required bool includePackage,
  }) {
    final buf = StringBuffer();
    for (var i = 0; i < edgeIds.length; i++) {
      final edge = graph.edges[edgeIds[i]];
      final fromNode = graph.nodes[edge.from];
      final toNode = graph.nodes[edge.to];
      if (i == 0) {
        buf.write(
          includePackage ? fromNode.qualifiedLabel : fromNode.displayLabel,
        );
      }
      buf
        ..write(' -[')
        ..write(edge.kind.wireName)
        ..write(']-> ')
        ..write(includePackage ? toNode.qualifiedLabel : toNode.displayLabel);
    }
    return buf.toString();
  }
}

/// Fast AND-OR retainer graph solver supporting forward reachability,
/// Lengauer-Tarjan dominators + Tarjan SCCs, exact single-cut ranking,
/// bounded `k <= maxK` minimal cut-set search, counterfactual simulation,
/// and diverse retention witness extraction.
final class RetainerSolver {
  /// Underlying immutable AND-OR retainer graph.
  final RetainerGraph graph;

  final int _n;
  final int _m;
  final Uint8List _isAndGate;
  final Uint8List _isRoot;
  final Int32List _inDegree;
  final Int32List _edgeFrom;
  final Int32List _edgeTo;
  final Int64List _nodeTotalBytes;
  final Int64List _nodeUnhitBytes;

  _BaselineTrace? _baselineCache;
  DominatorResult? _dominatorCache;

  /// Creates a [RetainerSolver] bound to [graph].
  RetainerSolver(this.graph)
    : _n = graph.nodeCount,
      _m = graph.edgeCount,
      _isAndGate = Uint8List(graph.nodeCount),
      _isRoot = Uint8List(graph.nodeCount),
      _inDegree = Int32List(graph.nodeCount),
      _edgeFrom = Int32List(graph.edgeCount),
      _edgeTo = Int32List(graph.edgeCount),
      _nodeTotalBytes = Int64List(graph.nodeCount),
      _nodeUnhitBytes = Int64List(graph.nodeCount) {
    for (var i = 0; i < _n; i++) {
      final node = graph.nodes[i];
      if (node.isAndGate) _isAndGate[i] = 1;
      if (node.isRoot) _isRoot[i] = 1;
      _inDegree[i] = graph.inDegree(i);
      _nodeTotalBytes[i] = node.totalBytes;
      _nodeUnhitBytes[i] = node.unhitBytes;
    }
    for (var i = 0; i < _m; i++) {
      final edge = graph.edges[i];
      _edgeFrom[i] = edge.from;
      _edgeTo[i] = edge.to;
    }
  }

  /// Runs O(V + E) forward AND-OR reachability from all graph roots while
  /// skipping every edge in [cutEdges].
  ReachabilityResult computeReachable({Set<int> cutEdges = const {}}) {
    final cutMask = cutEdges.isEmpty ? null : _buildEdgeMask(cutEdges);
    final mask = _propagateReachability(cutMask: cutMask);
    return _summarizeReachability(mask);
  }

  /// Computes Lengauer-Tarjan immediate dominators, dominator subtree byte
  /// totals, and iterative Tarjan SCCs on the baseline reachable subgraph.
  DominatorResult computeDominators() {
    final cached = _dominatorCache;
    if (cached != null) return cached;
    final baseline = _baseline();
    final dom = _computeLengauerTarjan(baseline.reachableMask);
    final scc = _computeTarjanScc(baseline.reachableMask);
    final result = DominatorResult._(
      dom.domTin,
      dom.domTout,
      immediateDominator: dom.immediateDominator.asUnmodifiableView(),
      dominatedNodeCount: dom.dominatedNodeCount.asUnmodifiableView(),
      dominatedTotalBytes: dom.dominatedTotalBytes.asUnmodifiableView(),
      dominatedUnhitBytes: dom.dominatedUnhitBytes.asUnmodifiableView(),
      sccOfNode: scc.sccOfNode.asUnmodifiableView(),
      sccCount: scc.sccCount,
      nonTrivialSccCount: scc.nonTrivialSccCount,
    );
    _dominatorCache = result;
    return result;
  }

  /// Returns all baseline-reachable node IDs with runtime-hit bytes
  /// (`totalBytes > unhitBytes`).
  Set<int> collectReachableHitNodes() {
    final reachable = _baseline().reachableMask;
    return {
      for (var i = 0; i < _n; i++)
        if (reachable[i] != 0 && _nodeTotalBytes[i] > _nodeUnhitBytes[i]) i,
    };
  }

  /// Computes baseline-reachable nodes that are runtime-hit, dominate a
  /// runtime-hit node, or are unambiguous required `dispatchTarget` inputs of
  /// a hot node.
  ///
  /// Backwards propagation traverses all `dispatchTarget` inputs of
  /// [RetainerNodeKind.andGate] nodes and single-predecessor `dispatchTarget`
  /// OR-nodes, avoiding multi-input `alloc_cone` OR-nodes so hot subclasses
  /// cannot poison cold sibling allocations.
  Set<int> computeHotNodes() {
    final reachable = _baseline().reachableMask;
    final dom = computeDominators();
    final hot = <int>{};
    final queue = <int>[];
    for (var i = 0; i < _n; i++) {
      if (reachable[i] == 0) continue;
      final directlyHit = _nodeTotalBytes[i] > _nodeUnhitBytes[i];
      final dominatesHit =
          dom.dominatedTotalBytes[i] > dom.dominatedUnhitBytes[i];
      if (directlyHit || dominatesHit) {
        hot.add(i);
        queue.add(i);
      }
    }
    _propagateHotDispatchInputs(reachable, hot, queue);
    return hot;
  }

  /// Ranks single-edge cuts (`k = 1`) eligible under [policy] by exact
  /// counterfactual `freedUnhitBytes` (falling back to `freedTotalBytes` and
  /// `freedNodeCount` on unweighted graphs).
  ///
  /// Uses Lengauer-Tarjan dominators for O(1) fast-path evaluation on edges
  /// whose dominator subtree does not feed external AND-gates, and exact
  /// incremental AND-OR suspect-set verification otherwise, guaranteeing
  /// byte-for-byte agreement with [simulateCut].
  ///
  /// When [collapseChains] is `true` (default), downstream single-cut edges
  /// whose freed subtree is contained in a higher-ranked head's freed subtree
  /// are collapsed into that head (recording
  /// [SingleCutImpact.collapsedChainCount],
  /// [SingleCutImpact.chainSinkEdgeId], and [SingleCutImpact.chainSinkLabel]
  /// along the majority-weight linear spine). Set [collapseChains] to `false`
  /// to inspect every individual cuttable edge uncollapsed.
  /// When [zeroHitOnly] is `true`, edges whose removal frees any runtime-hit
  /// bytes (`freedTotalBytes > freedUnhitBytes`) are excluded **before**
  /// chain collapsing so a hit-breaking ancestor cannot hide zero-hit
  /// downstream chains.
  List<SingleCutImpact> rankSingleCuts({
    CutPolicy policy = CutPolicy.boundary,
    Set<int> targetNodes = const {},
    int limit = 25,
    bool collapseChains = true,
    bool zeroHitOnly = false,
  }) {
    if (limit <= 0 || _m == 0) return const [];
    final baseline = _baseline();
    final dom = computeDominators();
    final activeTargets = _filterReachableTargets(
      targetNodes,
      baseline.reachableMask,
    );
    if (targetNodes.isNotEmpty && activeTargets.isEmpty) return const [];

    final targetMask = _buildNodeMask(activeTargets);
    final earliestPred = _findUniqueEarlierPredecessor(baseline);
    final reachesAnd = _computeReachesAnyAndGate(baseline.reachableMask);
    final verifier = _IncrementalCutVerifier(this, baseline);

    final impacts = <SingleCutImpact>[];
    for (var e = 0; e < _m; e++) {
      final impact = _evaluateSingleEdgeCut(
        e,
        policy: policy,
        baseline: baseline,
        dom: dom,
        earliestPred: earliestPred,
        reachesAnd: reachesAnd,
        activeTargets: activeTargets,
        targetMask: targetMask,
        verifier: verifier,
      );
      if (impact == null) continue;
      if (zeroHitOnly && impact.freedTotalBytes != impact.freedUnhitBytes) {
        continue;
      }
      impacts.add(impact);
    }

    impacts.sort(_compareSingleCutImpact);
    if (!collapseChains || impacts.length <= 1) {
      return impacts.length <= limit ? impacts : impacts.sublist(0, limit);
    }
    return _collapseDominatorChains(impacts, verifier, limit);
  }

  /// Simulates removing [cutEdgeIds] and returns the exact cascading set of
  /// newly unreachable nodes, byte totals, and per-package breakdown.
  CounterfactualResult simulateCut(Set<int> cutEdgeIds) {
    final baseline = _baseline();
    final cutMask = _buildEdgeMask(cutEdgeIds);
    final afterMask = _propagateReachability(cutMask: cutMask);
    final sortedCut = cutEdgeIds.toList()..sort();
    return _buildCounterfactual(sortedCut, baseline, afterMask);
  }

  /// Finds minimal cut-sets of size `1..maxK` disconnecting all reachable
  /// nodes in [targetNodes] using edges allowed by [policy], while keeping all
  /// reachable nodes in [preservedNodes] connected.
  ///
  /// Iterative deepening stops once minimum-cardinality cuts (`k_min`) are
  /// exhausted, exploring up to `min(maxK, k_min + extraDepth)` when
  /// [extraDepth] is greater than zero. Search also stops cleanly and sets
  /// [CutSearchResult.truncated] if [maxSearchNodes] or [maxSearchTime] is
  /// exceeded.
  CutSearchResult findMinimalCutSets(
    Set<int> targetNodes, {
    CutPolicy policy = CutPolicy.boundary,
    Set<int> preservedNodes = const {},
    int maxK = 5,
    int extraDepth = 0,
    int maxResults = 20,
    int maxSearchNodes = 50000,
    Duration? maxSearchTime = const Duration(seconds: 15),
  }) {
    RangeError.checkNotNegative(maxK, 'maxK');
    RangeError.checkNotNegative(extraDepth, 'extraDepth');
    RangeError.checkNotNegative(maxResults, 'maxResults');
    RangeError.checkNotNegative(maxSearchNodes, 'maxSearchNodes');
    if (maxSearchTime != null && maxSearchTime.isNegative) {
      throw ArgumentError.value(
        maxSearchTime,
        'maxSearchTime',
        'Must be non-negative.',
      );
    }
    final baseline = _baseline();
    final activeTargets = _filterReachableNodes(
      targetNodes,
      baseline.reachableMask,
      'targetNodes',
    );
    if (activeTargets.isEmpty) {
      return const CutSearchResult(
        targetNodeIds: {},
        cutSets: [],
        alreadyUnreachable: true,
      );
    }
    final activePreserved = _filterReachableNodes(
      preservedNodes,
      baseline.reachableMask,
      'preservedNodes',
    );
    if (_containsAnyRoot(activeTargets) ||
        _setsIntersect(activeTargets, activePreserved)) {
      return CutSearchResult(
        targetNodeIds: activeTargets,
        cutSets: const [],
        uncuttable: true,
      );
    }

    final cone = _extractBackwardCone(activeTargets, baseline.reachableMask);
    final cuttableMask = _buildCuttableMask(policy, activeTargets);
    final preservedChecker = activePreserved.isEmpty
        ? null
        : _buildPreservedChecker(activePreserved, baseline.reachableMask);
    if (preservedChecker != null) {
      _pruneSingleEdgePreservedBreakers(
        cone,
        cuttableMask,
        preservedChecker,
        baseline,
      );
    }

    final probe = _ConeWitnessExtractor(this, cone);
    if (probe.reachesAnyTarget(cuttableMask)) {
      return CutSearchResult(
        targetNodeIds: activeTargets,
        cutSets: const [],
        uncuttable: true,
        coneNodeCount: cone.nodeCount,
        coneEdgeCount: cone.edgeCount,
      );
    }
    if (maxK == 0 || maxResults == 0 || maxSearchNodes == 0) {
      return CutSearchResult(
        targetNodeIds: activeTargets,
        cutSets: const [],
        truncated: maxSearchNodes == 0 && maxK > 0 && maxResults > 0,
        coneNodeCount: cone.nodeCount,
        coneEdgeCount: cone.edgeCount,
      );
    }

    final searcher = _CutSetSearcher(
      solver: this,
      cone: cone,
      cuttableMask: cuttableMask,
      preservedChecker: preservedChecker,
      maxK: maxK,
      extraDepth: extraDepth,
      maxResults: maxResults,
      maxSearchNodes: maxSearchNodes,
      maxSearchTime: maxSearchTime,
    );
    return searcher.run(activeTargets);
  }

  /// Extracts up to [maxWitnesses] diverse minimal active AND-OR retention
  /// witnesses proving why nodes in [targetNodes] remain reachable from roots
  /// (avoiding [cutEdges]).
  List<RetentionWitness> explainTargets(
    Set<int> targetNodes, {
    int maxWitnesses = 5,
    Set<int> cutEdges = const {},
  }) {
    if (maxWitnesses <= 0 || targetNodes.isEmpty) return const [];
    final baseCutMask = cutEdges.isEmpty ? null : _buildEdgeMask(cutEdges);
    final reachMask = _propagateReachability(cutMask: baseCutMask);
    final activeTargets = _filterReachableTargets(targetNodes, reachMask);
    if (activeTargets.isEmpty) return const [];

    final cone = _extractBackwardCone(activeTargets, reachMask);
    final blocked = baseCutMask == null
        ? Uint8List(_m)
        : Uint8List.fromList(baseCutMask);
    return _collectDiverseWitnesses(cone, blocked, maxWitnesses);
  }

  _BaselineTrace _baseline() {
    final cached = _baselineCache;
    if (cached != null) return cached;
    final reachable = Uint8List(_n);
    final firingOrder = Int32List(_n)..fillRange(0, _n, -1);
    final orPredEdge = Int32List(_n)..fillRange(0, _n, -1);
    final remaining = _initialAndRemaining();
    final queue = Int32List(_n);
    var head = 0;
    var tail = 0;

    for (final root in graph.rootIds) {
      if (reachable[root] == 0) {
        reachable[root] = 1;
        firingOrder[root] = tail;
        queue[tail++] = root;
      }
    }

    final outOffsets = graph.outOffsets;
    final outEdgeIds = graph.outEdgeIds;
    while (head < tail) {
      final u = queue[head++];
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var i = start; i < end; i++) {
        final e = outEdgeIds[i];
        final v = _edgeTo[e];
        if (reachable[v] != 0) continue;
        if (_isAndGate[v] == 0) {
          reachable[v] = 1;
          firingOrder[v] = tail;
          orPredEdge[v] = e;
          queue[tail++] = v;
        } else if (--remaining[v] == 0) {
          reachable[v] = 1;
          firingOrder[v] = tail;
          queue[tail++] = v;
        }
      }
    }

    final trace = _BaselineTrace(
      this,
      reachableMask: reachable,
      firingOrder: firingOrder,
      orPredEdge: orPredEdge,
      reachableCount: tail,
    );
    _baselineCache = trace;
    return trace;
  }

  Uint8List _propagateReachability({Uint8List? cutMask}) {
    final reachable = Uint8List(_n);
    final remaining = _initialAndRemaining();
    final queue = Int32List(_n);
    var head = 0;
    var tail = _seedReachableRoots(reachable, queue);

    final outOffsets = graph.outOffsets;
    final outEdgeIds = graph.outEdgeIds;
    while (head < tail) {
      final u = queue[head++];
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var i = start; i < end; i++) {
        final e = outEdgeIds[i];
        if (cutMask != null && cutMask[e] != 0) continue;
        final v = _edgeTo[e];
        if (_tryFireNode(v, reachable, remaining)) queue[tail++] = v;
      }
    }
    return reachable;
  }

  int _seedReachableRoots(Uint8List reachable, Int32List queue) {
    var tail = 0;
    for (final root in graph.rootIds) {
      if (reachable[root] == 0) {
        reachable[root] = 1;
        queue[tail++] = root;
      }
    }
    return tail;
  }

  bool _tryFireNode(int v, Uint8List reachable, Int32List remaining) {
    if (reachable[v] != 0) return false;
    if (_isAndGate[v] != 0 && --remaining[v] != 0) return false;
    reachable[v] = 1;
    return true;
  }

  Int32List _initialAndRemaining() {
    final remaining = Int32List(_n);
    for (var i = 0; i < _n; i++) {
      if (_isAndGate[i] != 0) {
        final deg = _inDegree[i];
        remaining[i] = deg > 0 ? deg : -1;
      }
    }
    return remaining;
  }

  ReachabilityResult _summarizeReachability(Uint8List mask) {
    var count = 0;
    var total = 0;
    var unhit = 0;
    for (var i = 0; i < _n; i++) {
      if (mask[i] != 0) {
        count++;
        total += _nodeTotalBytes[i];
        unhit += _nodeUnhitBytes[i];
      }
    }
    return ReachabilityResult(
      reachableMask: mask.asUnmodifiableView(),
      reachableNodeCount: count,
      reachableTotalBytes: total,
      reachableUnhitBytes: unhit,
    );
  }

  void _propagateHotDispatchInputs(
    Uint8List reachable,
    Set<int> hot,
    List<int> queue,
  ) {
    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;
    var head = 0;
    while (head < queue.length) {
      final v = queue[head++];
      if (_isAndGate[v] != 0) {
        _enqueueHotAndInputs(v, inOffsets, inEdgeIds, hot, queue);
        continue;
      }
      final solePred = _singleReachableDispatchPred(
        v,
        reachable,
        inOffsets,
        inEdgeIds,
      );
      if (solePred != null && hot.add(solePred)) queue.add(solePred);
    }
  }

  void _enqueueHotAndInputs(
    int gateId,
    Int32List inOffsets,
    Int32List inEdgeIds,
    Set<int> hot,
    List<int> queue,
  ) {
    final start = inOffsets[gateId];
    final end = inOffsets[gateId + 1];
    for (var i = start; i < end; i++) {
      final edge = graph.edges[inEdgeIds[i]];
      if (edge.kind == RetainerEdgeKind.dispatchTarget && hot.add(edge.from)) {
        queue.add(edge.from);
      }
    }
  }

  int? _singleReachableDispatchPred(
    int nodeId,
    Uint8List reachable,
    Int32List inOffsets,
    Int32List inEdgeIds,
  ) {
    int? onlyPred;
    var count = 0;
    final start = inOffsets[nodeId];
    final end = inOffsets[nodeId + 1];
    for (var i = start; i < end; i++) {
      final edge = graph.edges[inEdgeIds[i]];
      if (reachable[edge.from] == 0) continue;
      if (++count > 1) return null;
      if (edge.kind != RetainerEdgeKind.dispatchTarget) return null;
      onlyPred = edge.from;
    }
    return onlyPred;
  }

  Uint8List _buildEdgeMask(Set<int> edgeIds) {
    final mask = Uint8List(_m);
    for (final id in edgeIds) {
      RangeError.checkValueInInterval(id, 0, _m - 1, 'cutEdgeIds');
      mask[id] = 1;
    }
    return mask;
  }

  Uint8List _buildNodeMask(Set<int> nodeIds) {
    final mask = Uint8List(_n);
    for (final id in nodeIds) {
      mask[id] = 1;
    }
    return mask;
  }

  Uint8List _buildCuttableMask(CutPolicy policy, Set<int> targetNodes) {
    final mask = Uint8List(_m);
    for (var e = 0; e < _m; e++) {
      if (policy.isCuttable(graph, graph.edges[e], targetNodes: targetNodes)) {
        mask[e] = 1;
      }
    }
    return mask;
  }

  Set<int> _filterReachableTargets(
    Set<int> targetNodes,
    Uint8List reachableMask,
  ) => _filterReachableNodes(targetNodes, reachableMask, 'targetNodes');

  Set<int> _filterReachableNodes(
    Set<int> nodeIds,
    Uint8List reachableMask,
    String argName,
  ) {
    final active = <int>{};
    for (final id in nodeIds) {
      RangeError.checkValueInInterval(id, 0, _n - 1, argName);
      if (reachableMask[id] != 0) active.add(id);
    }
    return active;
  }

  bool _containsAnyRoot(Set<int> nodeIds) {
    for (final id in nodeIds) {
      if (_isRoot[id] != 0) return true;
    }
    return false;
  }

  bool _setsIntersect(Set<int> a, Set<int> b) {
    if (a.isEmpty || b.isEmpty) return false;
    final (smaller, larger) = a.length <= b.length ? (a, b) : (b, a);
    for (final id in smaller) {
      if (larger.contains(id)) return true;
    }
    return false;
  }

  _PreservedChecker _buildPreservedChecker(
    Set<int> activePreserved,
    Uint8List reachableMask,
  ) {
    final preservedMask = _buildNodeMask(activePreserved);
    final inCone = Uint8List(_n);
    final queue = Int32List(_n);
    var head = 0;
    var tail = 0;
    for (final p in activePreserved) {
      inCone[p] = 1;
      queue[tail++] = p;
    }

    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;
    while (head < tail) {
      final v = queue[head++];
      final start = inOffsets[v];
      final end = inOffsets[v + 1];
      for (var i = start; i < end; i++) {
        final u = _edgeFrom[inEdgeIds[i]];
        if (reachableMask[u] != 0 && inCone[u] == 0) {
          inCone[u] = 1;
          queue[tail++] = u;
        }
      }
    }

    final coneRoots = Int32List.fromList([
      for (final r in graph.rootIds)
        if (inCone[r] != 0) r,
    ]);
    final coneAndGates = Int32List.fromList([
      for (var i = 0; i < tail; i++)
        if (_isAndGate[queue[i]] != 0) queue[i],
    ]);
    final adj = _buildConeOutAdjacency(queue, tail, inCone);
    return _PreservedChecker(
      solver: this,
      inConeMask: inCone,
      preservedMask: preservedMask,
      preservedCount: activePreserved.length,
      coneNodeCount: tail,
      coneRoots: coneRoots,
      coneAndGates: coneAndGates,
      outOffsets: adj.offsets,
      outEdgeIds: adj.edgeIds,
    );
  }

  _CsrEdges _buildConeOutAdjacency(
    Int32List coneNodes,
    int coneNodeCount,
    Uint8List inCone, {
    Uint8List? stopAtMask,
  }) {
    final counts = Int32List(_n);
    final total = _countConeOutDegrees(
      coneNodes,
      coneNodeCount,
      inCone,
      stopAtMask,
      counts,
    );
    final offsets = computePrefixSums(counts);
    final edgeIds = Int32List(total);
    final cursor = Int32List.fromList(offsets);
    final outOffsets = graph.outOffsets;
    final outEdgeIds = graph.outEdgeIds;
    for (var i = 0; i < coneNodeCount; i++) {
      final u = coneNodes[i];
      if (stopAtMask != null && stopAtMask[u] != 0) continue;
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var j = start; j < end; j++) {
        final e = outEdgeIds[j];
        if (inCone[_edgeTo[e]] != 0) edgeIds[cursor[u]++] = e;
      }
    }
    return _CsrEdges(offsets, edgeIds);
  }

  int _countConeOutDegrees(
    Int32List coneNodes,
    int coneNodeCount,
    Uint8List inCone,
    Uint8List? stopAtMask,
    Int32List counts,
  ) {
    final outOffsets = graph.outOffsets;
    final outEdgeIds = graph.outEdgeIds;
    var total = 0;
    for (var i = 0; i < coneNodeCount; i++) {
      final u = coneNodes[i];
      if (stopAtMask != null && stopAtMask[u] != 0) continue;
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var j = start; j < end; j++) {
        if (inCone[_edgeTo[outEdgeIds[j]]] != 0) {
          counts[u]++;
          total++;
        }
      }
    }
    return total;
  }

  void _pruneSingleEdgePreservedBreakers(
    _BackwardCone cone,
    Uint8List cuttableMask,
    _PreservedChecker preservedChecker,
    _BaselineTrace baseline,
  ) {
    final earliestPred = _findUniqueEarlierPredecessor(baseline);
    final verifier = _IncrementalCutVerifier(this, baseline);
    final preservedMask = preservedChecker.preservedMask;
    for (var i = 0; i < cone.outEdgeIds.length; i++) {
      final e = cone.outEdgeIds[i];
      if (cuttableMask[e] == 0 || !preservedChecker.canAffect(e)) continue;
      final v = _edgeTo[e];
      if (_isAndGate[v] == 0 && earliestPred[v] != e) continue;
      final impact = verifier.verifySingleCut(
        e,
        hasTargets: true,
        targetMask: preservedMask,
      );
      if (impact != null) cuttableMask[e] = 0;
    }
  }

  _CsrEdges _buildJustificationOutAdjacency(
    Uint8List reachable,
    Int32List orPredEdge,
  ) {
    final counts = Int32List(_n);
    var total = 0;
    _forEachJustificationEdge(reachable, orPredEdge, (e) {
      counts[_edgeFrom[e]]++;
      total++;
    });
    final offsets = computePrefixSums(counts);
    final edgeIds = Int32List(total);
    final cursor = Int32List.fromList(offsets);
    _forEachJustificationEdge(reachable, orPredEdge, (e) {
      edgeIds[cursor[_edgeFrom[e]]++] = e;
    });
    return _CsrEdges(offsets, edgeIds);
  }

  void _forEachJustificationEdge(
    Uint8List reachable,
    Int32List orPredEdge,
    void Function(int edgeId) visit,
  ) {
    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;
    for (var v = 0; v < _n; v++) {
      if (reachable[v] == 0 || _isRoot[v] != 0) continue;
      if (_isAndGate[v] == 0) {
        final e = orPredEdge[v];
        if (e != -1) visit(e);
        continue;
      }
      final start = inOffsets[v];
      final end = inOffsets[v + 1];
      for (var i = start; i < end; i++) {
        visit(inEdgeIds[i]);
      }
    }
  }

  Int32List _findUniqueEarlierPredecessor(_BaselineTrace baseline) {
    // For each reachable non-root OR-node v:
    //   >= 0: ID of the sole incoming edge e=(u->v) with order[u] < order[v]
    //   -1:   zero earlier predecessors
    //   -2:   2+ earlier predecessors (no single incoming edge can kill v)
    final result = Int32List(_n)..fillRange(0, _n, -1);
    final order = baseline.firingOrder;
    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;

    for (var v = 0; v < _n; v++) {
      if (baseline.reachableMask[v] == 0 ||
          _isRoot[v] != 0 ||
          _isAndGate[v] != 0) {
        continue;
      }
      final orderV = order[v];
      var unique = -1;
      final start = inOffsets[v];
      final end = inOffsets[v + 1];
      for (var i = start; i < end; i++) {
        final e = inEdgeIds[i];
        final orderU = order[_edgeFrom[e]];
        if (orderU >= 0 && orderU < orderV) {
          if (unique == -1) {
            unique = e;
          } else {
            unique = -2;
            break;
          }
        }
      }
      result[v] = unique;
    }
    return result;
  }

  Uint8List _computeReachesAnyAndGate(Uint8List reachable) {
    final flags = Uint8List(_n);
    final queue = Int32List(_n);
    var head = 0;
    var tail = 0;

    for (var i = 0; i < _n; i++) {
      if (_isAndGate[i] != 0 && reachable[i] != 0) {
        flags[i] = 1;
        queue[tail++] = i;
      }
    }

    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;
    while (head < tail) {
      final v = queue[head++];
      final start = inOffsets[v];
      final end = inOffsets[v + 1];
      for (var i = start; i < end; i++) {
        final u = _edgeFrom[inEdgeIds[i]];
        if (reachable[u] != 0 && flags[u] == 0) {
          flags[u] = 1;
          queue[tail++] = u;
        }
      }
    }
    return flags;
  }

  SingleCutImpact? _evaluateSingleEdgeCut(
    int edgeId, {
    required CutPolicy policy,
    required _BaselineTrace baseline,
    required DominatorResult dom,
    required Int32List earliestPred,
    required Uint8List reachesAnd,
    required Set<int> activeTargets,
    required Uint8List targetMask,
    required _IncrementalCutVerifier verifier,
  }) {
    final u = _edgeFrom[edgeId];
    final v = _edgeTo[edgeId];
    if (baseline.reachableMask[u] == 0 ||
        baseline.reachableMask[v] == 0 ||
        _isRoot[v] != 0) {
      return null;
    }
    if (!policy.isCuttable(
      graph,
      graph.edges[edgeId],
      targetNodes: activeTargets,
    )) {
      return null;
    }
    if (_isAndGate[v] == 0 && earliestPred[v] != edgeId) return null;

    if (reachesAnd[v] == 0) {
      if (!_isTrueDominatorBridge(edgeId, v, baseline.reachableMask, dom)) {
        return null;
      }
      final freedTargets = activeTargets.isEmpty
          ? 0
          : _countDominatedTargets(v, activeTargets, dom);
      if (activeTargets.isNotEmpty && freedTargets == 0) return null;
      return SingleCutImpact(
        edgeId: edgeId,
        freedNodeCount: dom.dominatedNodeCount[v],
        freedTotalBytes: dom.dominatedTotalBytes[v],
        freedUnhitBytes: dom.dominatedUnhitBytes[v],
        freedTargetCount: freedTargets,
      );
    }

    return verifier.verifySingleCut(
      edgeId,
      hasTargets: activeTargets.isNotEmpty,
      targetMask: targetMask,
    );
  }

  bool _isTrueDominatorBridge(
    int edgeId,
    int v,
    Uint8List reachable,
    DominatorResult dom,
  ) {
    final start = graph.inOffsets[v];
    final end = graph.inOffsets[v + 1];
    for (var i = start; i < end; i++) {
      final other = graph.inEdgeIds[i];
      if (other == edgeId) continue;
      final pred = _edgeFrom[other];
      if (reachable[pred] != 0 && !dom.dominates(v, pred)) return false;
    }
    return true;
  }

  int _countDominatedTargets(
    int v,
    Set<int> activeTargets,
    DominatorResult dom,
  ) {
    var count = 0;
    for (final t in activeTargets) {
      if (dom.dominates(v, t)) count++;
    }
    return count;
  }

  List<SingleCutImpact> _collapseDominatorChains(
    List<SingleCutImpact> sortedImpacts,
    _IncrementalCutVerifier verifier,
    int limit,
  ) {
    final ownerOfNode = Int32List(_n)..fillRange(0, _n, -1);
    final spineEpochOfNode = Int32List(_n);
    final groups = <_ChainGroup>[];
    var nextEpoch = 0;

    for (final cand in sortedImpacts) {
      final dest = _edgeTo[cand.edgeId];
      final owner = ownerOfNode[dest];
      if (owner != -1) {
        nextEpoch = _tryExtendChainSpine(
          groups[owner],
          owner,
          cand,
          dest,
          ownerOfNode,
          spineEpochOfNode,
          verifier,
          nextEpoch,
        );
        continue;
      }
      if (groups.length >= limit) {
        if (!_canExtendAnyGroup(groups, cand)) break;
        continue;
      }
      final headIdx = groups.length;
      final epoch = ++nextEpoch;
      groups.add(_ChainGroup(cand, epoch));
      verifier.forEachDeadNode(cand.edgeId, (nodeId) {
        if (ownerOfNode[nodeId] == -1) {
          ownerOfNode[nodeId] = headIdx;
          spineEpochOfNode[nodeId] = epoch;
        }
      });
    }

    return [for (final group in groups) group.toImpact(graph)];
  }

  int _tryExtendChainSpine(
    _ChainGroup group,
    int owner,
    SingleCutImpact cand,
    int dest,
    Int32List ownerOfNode,
    Int32List spineEpochOfNode,
    _IncrementalCutVerifier verifier,
    int nextEpoch,
  ) {
    if (spineEpochOfNode[dest] != group.currentSpineEpoch ||
        !group.canAdvanceSpine(cand)) {
      return nextEpoch;
    }
    final epoch = ++nextEpoch;
    group.advanceSpine(cand, epoch);
    verifier.forEachDeadNode(cand.edgeId, (nodeId) {
      if (ownerOfNode[nodeId] == owner) spineEpochOfNode[nodeId] = epoch;
    });
    return epoch;
  }

  bool _canExtendAnyGroup(List<_ChainGroup> groups, SingleCutImpact cand) {
    for (final group in groups) {
      if (group.isMajorityWeight(cand)) return true;
    }
    return false;
  }

  CounterfactualResult _buildCounterfactual(
    List<int> sortedCut,
    _BaselineTrace baseline,
    Uint8List afterMask,
  ) {
    final freedIds = <int>[];
    var afterCount = 0;
    var freedTotal = 0;
    var freedUnhit = 0;
    final pkgCounts = <String, _PkgAccum>{};

    for (var i = 0; i < _n; i++) {
      if (afterMask[i] != 0) {
        afterCount++;
        continue;
      }
      if (baseline.reachableMask[i] == 0) continue;
      freedIds.add(i);
      final total = _nodeTotalBytes[i];
      final unhit = _nodeUnhitBytes[i];
      freedTotal += total;
      freedUnhit += unhit;
      _accumulatePackage(pkgCounts, graph.nodes[i], total, unhit);
    }

    return CounterfactualResult(
      cutEdgeIds: List<int>.unmodifiable(sortedCut),
      freedNodeIds: List<int>.unmodifiable(freedIds),
      baselineReachableCount: baseline.reachableCount,
      afterReachableCount: afterCount,
      freedTotalBytes: freedTotal,
      freedUnhitBytes: freedUnhit,
      packageBreakdown: _finalizePackageBreakdown(pkgCounts),
    );
  }

  _BackwardCone _extractBackwardCone(
    Set<int> activeTargets,
    Uint8List reachableMask,
  ) {
    final targetMask = _buildNodeMask(activeTargets);
    final inCone = Uint8List(_n);
    final queue = Int32List(_n);
    var head = 0;
    var tail = 0;

    for (final t in activeTargets) {
      inCone[t] = 1;
      queue[tail++] = t;
    }

    final inOffsets = graph.inOffsets;
    final inEdgeIds = graph.inEdgeIds;
    while (head < tail) {
      final v = queue[head++];
      final start = inOffsets[v];
      final end = inOffsets[v + 1];
      for (var i = start; i < end; i++) {
        final u = _edgeFrom[inEdgeIds[i]];
        if (reachableMask[u] == 0 || targetMask[u] != 0 || inCone[u] != 0) {
          continue;
        }
        inCone[u] = 1;
        queue[tail++] = u;
      }
    }

    final coneNodes = Int32List(tail);
    for (var i = 0; i < tail; i++) {
      coneNodes[i] = queue[i];
    }
    final coneRoots = <int>[
      for (final r in graph.rootIds)
        if (inCone[r] != 0) r,
    ];
    final coneOut = _buildConeOutAdjacency(
      coneNodes,
      tail,
      inCone,
      stopAtMask: targetMask,
    );
    return _BackwardCone(
      inConeMask: inCone,
      targetMask: targetMask,
      coneNodes: coneNodes,
      coneRoots: Int32List.fromList(coneRoots),
      outOffsets: coneOut.offsets,
      outEdgeIds: coneOut.edgeIds,
    );
  }

  List<RetentionWitness> _collectDiverseWitnesses(
    _BackwardCone cone,
    Uint8List blocked,
    int maxWitnesses,
  ) {
    final extractor = _ConeWitnessExtractor(this, cone);
    final witnesses = <RetentionWitness>[];
    final seenEdgeSignatures = <String>{};

    while (witnesses.length < maxWitnesses) {
      final raw = extractor.findWitness(blocked);
      if (raw == null) break;
      final witness = _materializeWitness(raw);
      final sig = witness.edgeIds.join(',');
      if (seenEdgeSignatures.add(sig)) {
        witnesses.add(witness);
      }
      if (witnesses.length >= maxWitnesses) break;
      if (!_blockNextFrontierEdge(raw, blocked, extractor)) break;
    }
    return List<RetentionWitness>.unmodifiable(witnesses);
  }

  bool _blockNextFrontierEdge(
    _RawWitness raw,
    Uint8List blocked,
    _ConeWitnessExtractor extractor,
  ) {
    final candidates = _extractWitnessDiversifyEdges(raw);
    for (final edgeId in candidates) {
      if (blocked[edgeId] != 0) continue;
      blocked[edgeId] = 1;
      if (extractor.reachesAnyTarget(blocked)) return true;
      blocked[edgeId] = 0;
    }
    return false;
  }

  /// Returns all non-plumbing edges in [raw] ordered closest-to-target first
  /// (reverse topological order) so multi-root graphs with a shared suffix
  /// walk past bridge suffix edges to block upstream root branches.
  List<int> _extractWitnessDiversifyEdges(_RawWitness raw) {
    final candidates = <int>[];
    for (var i = raw.edgeIds.length - 1; i >= 0; i--) {
      final e = raw.edgeIds[i];
      final edge = graph.edges[e];
      if (edge.kind == RetainerEdgeKind.dispatchTarget ||
          edge.kind == RetainerEdgeKind.entryPoint ||
          _isRoot[edge.from] != 0) {
        continue;
      }
      candidates.add(e);
    }
    return candidates;
  }

  RetentionWitness _materializeWitness(_RawWitness raw) {
    final nodes = raw.nodeIds;
    final andGates = [
      for (final id in nodes)
        if (_isAndGate[id] != 0) id,
    ];
    return RetentionWitness(
      targetNodeId: raw.targetNodeId,
      nodeIds: List<int>.unmodifiable(nodes),
      edgeIds: List<int>.unmodifiable(raw.edgeIds),
      andGateNodeIds: List<int>.unmodifiable(andGates),
    );
  }

  _DomComputation _computeLengauerTarjan(Uint8List reachable) {
    final lt = _LengauerTarjan(this, reachable);
    return lt.compute();
  }

  _SccComputation _computeTarjanScc(Uint8List reachable) {
    final scc = _TarjanScc(this, reachable);
    return scc.compute();
  }
}

final class _CsrEdges {
  final Int32List offsets;
  final Int32List edgeIds;

  const _CsrEdges(this.offsets, this.edgeIds);
}

final class _BaselineTrace {
  final RetainerSolver _solver;
  final Uint8List reachableMask;
  final Int32List firingOrder;
  final Int32List orPredEdge;
  final int reachableCount;
  _CsrEdges? _justificationAdjacency;

  _BaselineTrace(
    this._solver, {
    required this.reachableMask,
    required this.firingOrder,
    required this.orPredEdge,
    required this.reachableCount,
  });

  _CsrEdges get justificationAdjacency => _justificationAdjacency ??= _solver
      ._buildJustificationOutAdjacency(reachableMask, orPredEdge);
}

final class _BackwardCone {
  final Uint8List inConeMask;
  final Uint8List targetMask;
  final Int32List coneNodes;
  final Int32List coneRoots;
  final Int32List outOffsets;
  final Int32List outEdgeIds;

  const _BackwardCone({
    required this.inConeMask,
    required this.targetMask,
    required this.coneNodes,
    required this.coneRoots,
    required this.outOffsets,
    required this.outEdgeIds,
  });

  int get nodeCount => coneNodes.length;
  int get edgeCount => outEdgeIds.length;
}

final class _RawWitness {
  final int targetNodeId;
  final List<int> nodeIds;
  final List<int> edgeIds;

  const _RawWitness({
    required this.targetNodeId,
    required this.nodeIds,
    required this.edgeIds,
  });
}

final class _DomComputation {
  final Int32List immediateDominator;
  final Int32List dominatedNodeCount;
  final Int64List dominatedTotalBytes;
  final Int64List dominatedUnhitBytes;
  final Int32List domTin;
  final Int32List domTout;

  const _DomComputation({
    required this.immediateDominator,
    required this.dominatedNodeCount,
    required this.dominatedTotalBytes,
    required this.dominatedUnhitBytes,
    required this.domTin,
    required this.domTout,
  });
}

final class _SccComputation {
  final Int32List sccOfNode;
  final int sccCount;
  final int nonTrivialSccCount;

  const _SccComputation({
    required this.sccOfNode,
    required this.sccCount,
    required this.nonTrivialSccCount,
  });
}

final class _PkgAccum {
  int nodeCount = 0;
  int totalBytes = 0;
  int unhitBytes = 0;
}

/// Iterative Lengauer-Tarjan dominator-tree builder with path compression.
final class _LengauerTarjan {
  final RetainerSolver _solver;
  final Uint8List _reachable;
  final int _n;
  final int _superRoot;

  final Int32List _dfn;
  final Int32List _vertex;
  final Int32List _parent;
  final Int32List _semi;
  final Int32List _ancestor;
  final Int32List _label;
  final Int32List _idom;
  final Int32List _bucketHead;
  final Int32List _bucketNext;
  final Int32List _compressStack;

  int _dfsCount = 0;

  _LengauerTarjan(this._solver, this._reachable)
    : _n = _solver._n,
      _superRoot = _solver._n,
      _dfn = Int32List(_solver._n + 1),
      _vertex = Int32List(_solver._n + 2),
      _parent = Int32List(_solver._n + 1)..fillRange(0, _solver._n + 1, -1),
      _semi = Int32List(_solver._n + 1),
      _ancestor = Int32List(_solver._n + 1)..fillRange(0, _solver._n + 1, -1),
      _label = Int32List(_solver._n + 1),
      _idom = Int32List(_solver._n + 1)..fillRange(0, _solver._n + 1, -1),
      _bucketHead = Int32List(_solver._n + 1)..fillRange(0, _solver._n + 1, -1),
      _bucketNext = Int32List(_solver._n + 1)..fillRange(0, _solver._n + 1, -1),
      _compressStack = Int32List(_solver._n + 1);

  _DomComputation compute() {
    _runIterativeDfs();
    for (var v = 0; v <= _n; v++) {
      _semi[v] = _dfn[v];
      _label[v] = v;
    }
    _computeSemiAndImplicitIdom();
    _resolveExplicitIdom();
    return _buildDomSummary();
  }

  void _runIterativeDfs() {
    final roots = _solver.graph.rootIds;
    final outOffsets = _solver.graph.outOffsets;
    final outEdgeIds = _solver.graph.outEdgeIds;
    final edgeTo = _solver._edgeTo;

    final stackNode = Int32List(_n + 1);
    final stackCursor = Int32List(_n + 1);

    _dfsCount = 1;
    _dfn[_superRoot] = 1;
    _vertex[1] = _superRoot;
    stackNode[0] = _superRoot;
    stackCursor[0] = 0;
    var sp = 1;

    while (sp > 0) {
      final u = stackNode[sp - 1];
      final cur = stackCursor[sp - 1];
      final next = _nextDfsNeighbor(
        u,
        cur,
        roots,
        outOffsets,
        outEdgeIds,
        edgeTo,
      );
      if (next == -1) {
        sp--;
        continue;
      }
      stackCursor[sp - 1] = cur + 1;
      if (_reachable[next] == 0 || _dfn[next] != 0) continue;
      _dfn[next] = ++_dfsCount;
      _vertex[_dfsCount] = next;
      _parent[next] = u;
      stackNode[sp] = next;
      stackCursor[sp] = outOffsets[next];
      sp++;
    }
  }

  int _nextDfsNeighbor(
    int u,
    int cursor,
    List<int> roots,
    Int32List outOffsets,
    Int32List outEdgeIds,
    Int32List edgeTo,
  ) {
    if (u == _superRoot) {
      return cursor < roots.length ? roots[cursor] : -1;
    }
    return cursor < outOffsets[u + 1] ? edgeTo[outEdgeIds[cursor]] : -1;
  }

  void _computeSemiAndImplicitIdom() {
    final inOffsets = _solver.graph.inOffsets;
    final inEdgeIds = _solver.graph.inEdgeIds;
    final edgeFrom = _solver._edgeFrom;
    final isRoot = _solver._isRoot;

    for (var i = _dfsCount; i >= 2; i--) {
      final w = _vertex[i];
      if (isRoot[w] != 0) {
        _semi[w] = 1;
      } else {
        _updateSemidominator(w, inOffsets, inEdgeIds, edgeFrom);
      }

      final semiVertex = _vertex[_semi[w]];
      _bucketNext[w] = _bucketHead[semiVertex];
      _bucketHead[semiVertex] = w;

      final p = _parent[w];
      _ancestor[w] = p;
      _drainBucket(p);
    }
  }

  void _updateSemidominator(
    int w,
    Int32List inOffsets,
    Int32List inEdgeIds,
    Int32List edgeFrom,
  ) {
    final start = inOffsets[w];
    final end = inOffsets[w + 1];
    for (var j = start; j < end; j++) {
      final v = edgeFrom[inEdgeIds[j]];
      if (_dfn[v] == 0) continue;
      final u = _eval(v);
      if (_semi[u] < _semi[w]) _semi[w] = _semi[u];
    }
  }

  void _drainBucket(int p) {
    for (var v = _bucketHead[p]; v != -1; v = _bucketNext[v]) {
      final u = _eval(v);
      _idom[v] = _semi[u] < _semi[v] ? u : p;
    }
    _bucketHead[p] = -1;
  }

  int _eval(int v) {
    if (_ancestor[v] == -1) return v;
    _compress(v);
    return _label[v];
  }

  void _compress(int v) {
    var top = 0;
    var cur = v;
    while (_ancestor[_ancestor[cur]] != -1) {
      _compressStack[top++] = cur;
      cur = _ancestor[cur];
    }
    for (var i = top - 1; i >= 0; i--) {
      final x = _compressStack[i];
      final a = _ancestor[x];
      if (_semi[_label[a]] < _semi[_label[x]]) {
        _label[x] = _label[a];
      }
      _ancestor[x] = _ancestor[a];
    }
  }

  void _resolveExplicitIdom() {
    for (var i = 2; i <= _dfsCount; i++) {
      final w = _vertex[i];
      if (_idom[w] != _vertex[_semi[w]]) {
        _idom[w] = _idom[_idom[w]];
      }
    }
  }

  _DomComputation _buildDomSummary() {
    final publicIdom = Int32List(_n)..fillRange(0, _n, -1);
    final domCount = Int32List(_n);
    final domTotal = Int64List(_n);
    final domUnhit = Int64List(_n);

    for (var i = 2; i <= _dfsCount; i++) {
      final w = _vertex[i];
      final d = _idom[w];
      publicIdom[w] = d == _superRoot ? -1 : d;
      domCount[w] = 1;
      domTotal[w] = _solver._nodeTotalBytes[w];
      domUnhit[w] = _solver._nodeUnhitBytes[w];
    }

    for (var i = _dfsCount; i >= 2; i--) {
      final w = _vertex[i];
      final d = publicIdom[w];
      if (d != -1) {
        domCount[d] += domCount[w];
        domTotal[d] += domTotal[w];
        domUnhit[d] += domUnhit[w];
      }
    }

    final (domTin, domTout) = _computeDomEulerIntervals(publicIdom);
    return _DomComputation(
      immediateDominator: publicIdom,
      dominatedNodeCount: domCount,
      dominatedTotalBytes: domTotal,
      dominatedUnhitBytes: domUnhit,
      domTin: domTin,
      domTout: domTout,
    );
  }

  (Int32List, Int32List) _computeDomEulerIntervals(Int32List publicIdom) {
    final childHead = Int32List(_n + 1)..fillRange(0, _n + 1, -1);
    final childNext = Int32List(_n)..fillRange(0, _n, -1);
    for (var i = 2; i <= _dfsCount; i++) {
      final w = _vertex[i];
      final parent = publicIdom[w] == -1 ? _superRoot : publicIdom[w];
      childNext[w] = childHead[parent];
      childHead[parent] = w;
    }

    final domTin = Int32List(_n);
    final domTout = Int32List(_n);
    final stackNode = Int32List(_n + 1);
    final stackChild = Int32List(_n + 1);
    var sp = 1;
    stackNode[0] = _superRoot;
    stackChild[0] = childHead[_superRoot];
    var timer = 0;

    while (sp > 0) {
      final u = stackNode[sp - 1];
      final nextChild = stackChild[sp - 1];
      if (nextChild == -1) {
        if (u != _superRoot) domTout[u] = timer;
        sp--;
        continue;
      }
      stackChild[sp - 1] = childNext[nextChild];
      domTin[nextChild] = ++timer;
      stackNode[sp] = nextChild;
      stackChild[sp] = childHead[nextChild];
      sp++;
    }
    return (domTin, domTout);
  }
}

/// Iterative Tarjan SCC decomposition over the reachable subgraph.
final class _TarjanScc {
  final RetainerSolver _solver;
  final Uint8List _reachable;
  final int _n;

  final Int32List _index;
  final Int32List _low;
  final Uint8List _onStack;
  final Int32List _sccOfNode;
  final Int32List _tarjanStack;
  final Int32List _dfsNode;
  final Int32List _dfsCursor;

  int _nextIndex = 1;
  int _tarjanTop = 0;
  int _sccCount = 0;
  int _nonTrivial = 0;

  _TarjanScc(this._solver, this._reachable)
    : _n = _solver._n,
      _index = Int32List(_solver._n),
      _low = Int32List(_solver._n),
      _onStack = Uint8List(_solver._n),
      _sccOfNode = Int32List(_solver._n)..fillRange(0, _solver._n, -1),
      _tarjanStack = Int32List(_solver._n),
      _dfsNode = Int32List(_solver._n),
      _dfsCursor = Int32List(_solver._n);

  _SccComputation compute() {
    for (var v = 0; v < _n; v++) {
      if (_reachable[v] != 0 && _index[v] == 0) {
        _visitFrom(v);
      }
    }
    return _SccComputation(
      sccOfNode: _sccOfNode,
      sccCount: _sccCount,
      nonTrivialSccCount: _nonTrivial,
    );
  }

  void _visitFrom(int start) {
    final outOffsets = _solver.graph.outOffsets;
    final outEdgeIds = _solver.graph.outEdgeIds;
    final edgeTo = _solver._edgeTo;

    _pushVertex(start, outOffsets[start], 0);
    var sp = 1;

    while (sp > 0) {
      final u = _dfsNode[sp - 1];
      final cur = _dfsCursor[sp - 1];
      if (cur < outOffsets[u + 1]) {
        _dfsCursor[sp - 1] = cur + 1;
        sp = _visitNeighbor(u, edgeTo[outEdgeIds[cur]], outOffsets, sp);
        continue;
      }
      sp = _finishVertex(u, sp - 1);
    }
  }

  int _visitNeighbor(int u, int w, Int32List outOffsets, int sp) {
    if (_reachable[w] == 0) return sp;
    if (_index[w] == 0) {
      _pushVertex(w, outOffsets[w], sp);
      return sp + 1;
    }
    if (_onStack[w] != 0 && _index[w] < _low[u]) _low[u] = _index[w];
    return sp;
  }

  int _finishVertex(int u, int sp) {
    if (_low[u] == _index[u]) _emitScc(u);
    if (sp > 0) {
      final parent = _dfsNode[sp - 1];
      if (_low[u] < _low[parent]) _low[parent] = _low[u];
    }
    return sp;
  }

  void _pushVertex(int v, int startCursor, int sp) {
    final idx = _nextIndex++;
    _index[v] = idx;
    _low[v] = idx;
    _onStack[v] = 1;
    _tarjanStack[_tarjanTop++] = v;
    _dfsNode[sp] = v;
    _dfsCursor[sp] = startCursor;
  }

  void _emitScc(int root) {
    final id = _sccCount++;
    var size = 0;
    while (true) {
      final w = _tarjanStack[--_tarjanTop];
      _onStack[w] = 0;
      _sccOfNode[w] = id;
      size++;
      if (w == root) break;
    }
    if (size > 1 || _hasSelfLoop(root)) _nonTrivial++;
  }

  bool _hasSelfLoop(int u) {
    final start = _solver.graph.outOffsets[u];
    final end = _solver.graph.outOffsets[u + 1];
    final outEdgeIds = _solver.graph.outEdgeIds;
    final edgeTo = _solver._edgeTo;
    for (var i = start; i < end; i++) {
      if (edgeTo[outEdgeIds[i]] == u) return true;
    }
    return false;
  }
}

/// Zero-allocation exact incremental verifier for single-edge cuts whose
/// dominator subtree interacts with external AND-gates.
final class _IncrementalCutVerifier {
  final RetainerSolver _solver;
  final _BaselineTrace _baseline;

  final Int32List _suspectStamp;
  final Int32List _revivedStamp;
  final Int32List _andRem;
  final Int32List _suspectList;
  final Int32List _reviveQueue;

  int _stamp = 0;

  _IncrementalCutVerifier(this._solver, this._baseline)
    : _suspectStamp = Int32List(_solver._n),
      _revivedStamp = Int32List(_solver._n),
      _andRem = Int32List(_solver._n),
      _suspectList = Int32List(_solver._n),
      _reviveQueue = Int32List(_solver._n);

  void forEachDeadNode(int cutEdgeId, void Function(int nodeId) visit) {
    final stamp = ++_stamp;
    final v = _solver._edgeTo[cutEdgeId];
    final suspectCount = _collectSuspects(v, stamp);
    final reviveTail = _seedRevivals(cutEdgeId, suspectCount, stamp);
    _propagateRevivals(cutEdgeId, reviveTail, stamp);
    for (var i = 0; i < suspectCount; i++) {
      final node = _suspectList[i];
      if (_revivedStamp[node] != stamp) visit(node);
    }
  }

  SingleCutImpact? verifySingleCut(
    int cutEdgeId, {
    required bool hasTargets,
    required Uint8List targetMask,
  }) {
    final stamp = ++_stamp;
    final v = _solver._edgeTo[cutEdgeId];
    final suspectCount = _collectSuspects(v, stamp);
    final reviveTail = _seedRevivals(cutEdgeId, suspectCount, stamp);
    _propagateRevivals(cutEdgeId, reviveTail, stamp);
    return _summarizeDead(
      cutEdgeId,
      suspectCount,
      stamp,
      hasTargets: hasTargets,
      targetMask: targetMask,
    );
  }

  int _collectSuspects(int startNode, int stamp) {
    final offsets = _baseline.justificationAdjacency.offsets;
    final edgeIds = _baseline.justificationAdjacency.edgeIds;
    final edgeTo = _solver._edgeTo;

    _suspectStamp[startNode] = stamp;
    _suspectList[0] = startNode;
    var head = 0;
    var tail = 1;

    while (head < tail) {
      final u = _suspectList[head++];
      final start = offsets[u];
      final end = offsets[u + 1];
      for (var i = start; i < end; i++) {
        final w = edgeTo[edgeIds[i]];
        if (_suspectStamp[w] != stamp) {
          _suspectStamp[w] = stamp;
          _suspectList[tail++] = w;
        }
      }
    }
    return tail;
  }

  int _seedRevivals(int cutEdgeId, int suspectCount, int stamp) {
    final inOffsets = _solver.graph.inOffsets;
    final inEdgeIds = _solver.graph.inEdgeIds;
    final edgeFrom = _solver._edgeFrom;
    final reachable = _baseline.reachableMask;
    final isAnd = _solver._isAndGate;
    var reviveTail = 0;

    for (var i = 0; i < suspectCount; i++) {
      final node = _suspectList[i];
      if (isAnd[node] != 0) {
        _andRem[node] = _countUnsatisfiedAndInputs(
          node,
          cutEdgeId,
          stamp,
          inOffsets,
          inEdgeIds,
          edgeFrom,
        );
        continue;
      }
      if (_hasSurvivingOrPredecessor(
        node,
        cutEdgeId,
        stamp,
        reachable,
        inOffsets,
        inEdgeIds,
        edgeFrom,
      )) {
        _revivedStamp[node] = stamp;
        _reviveQueue[reviveTail++] = node;
      }
    }
    return reviveTail;
  }

  int _countUnsatisfiedAndInputs(
    int node,
    int cutEdgeId,
    int stamp,
    Int32List inOffsets,
    Int32List inEdgeIds,
    Int32List edgeFrom,
  ) {
    var needed = 0;
    final start = inOffsets[node];
    final end = inOffsets[node + 1];
    for (var i = start; i < end; i++) {
      final e = inEdgeIds[i];
      if (e == cutEdgeId) return -1;
      if (_suspectStamp[edgeFrom[e]] == stamp) needed++;
    }
    return needed == 0 ? -1 : needed;
  }

  bool _hasSurvivingOrPredecessor(
    int node,
    int cutEdgeId,
    int stamp,
    Uint8List reachable,
    Int32List inOffsets,
    Int32List inEdgeIds,
    Int32List edgeFrom,
  ) {
    final start = inOffsets[node];
    final end = inOffsets[node + 1];
    for (var i = start; i < end; i++) {
      final e = inEdgeIds[i];
      if (e == cutEdgeId) continue;
      final pred = edgeFrom[e];
      if (reachable[pred] != 0 && _suspectStamp[pred] != stamp) return true;
    }
    return false;
  }

  void _propagateRevivals(int cutEdgeId, int tail, int stamp) {
    final outOffsets = _solver.graph.outOffsets;
    final outEdgeIds = _solver.graph.outEdgeIds;
    final edgeTo = _solver._edgeTo;
    final isAnd = _solver._isAndGate;
    var head = 0;

    while (head < tail) {
      final u = _reviveQueue[head++];
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var i = start; i < end; i++) {
        final e = outEdgeIds[i];
        if (e == cutEdgeId) continue;
        final w = edgeTo[e];
        if (_suspectStamp[w] != stamp || _revivedStamp[w] == stamp) continue;
        if (isAnd[w] == 0) {
          _revivedStamp[w] = stamp;
          _reviveQueue[tail++] = w;
        } else if (_andRem[w] > 0 && --_andRem[w] == 0) {
          _revivedStamp[w] = stamp;
          _reviveQueue[tail++] = w;
        }
      }
    }
  }

  SingleCutImpact? _summarizeDead(
    int cutEdgeId,
    int suspectCount,
    int stamp, {
    required bool hasTargets,
    required Uint8List targetMask,
  }) {
    var deadNodes = 0;
    var deadTotal = 0;
    var deadUnhit = 0;
    var deadTargets = 0;

    for (var i = 0; i < suspectCount; i++) {
      final node = _suspectList[i];
      if (_revivedStamp[node] == stamp) continue;
      deadNodes++;
      deadTotal += _solver._nodeTotalBytes[node];
      deadUnhit += _solver._nodeUnhitBytes[node];
      if (hasTargets && targetMask[node] != 0) deadTargets++;
    }
    if (deadNodes == 0 || (hasTargets && deadTargets == 0)) return null;
    return SingleCutImpact(
      edgeId: cutEdgeId,
      freedNodeCount: deadNodes,
      freedTotalBytes: deadTotal,
      freedUnhitBytes: deadUnhit,
      freedTargetCount: deadTargets,
    );
  }
}

/// Reusable witness extractor operating strictly inside the backward cone.
final class _ConeWitnessExtractor {
  final RetainerSolver _solver;
  final _BackwardCone _cone;

  final Int32List _reachStamp;
  final Int32List _andRem;
  final Int32List _orPredEdge;
  final Int32List _queue;
  final Int32List _traceStamp;
  final Int32List _traceStack;
  final Int32List _orderOfNode;

  int _stamp = 0;

  _ConeWitnessExtractor(this._solver, this._cone)
    : _reachStamp = Int32List(_solver._n),
      _andRem = Int32List(_solver._n),
      _orPredEdge = Int32List(_solver._n),
      _queue = Int32List(_cone.nodeCount),
      _traceStamp = Int32List(_solver._n),
      _traceStack = Int32List(_cone.nodeCount),
      _orderOfNode = Int32List(_solver._n);

  /// Finds a minimal active AND-OR witness from roots to any target in the
  /// cone while ignoring edges with non-zero entries in [cutMask] (and
  /// optional [extraBlocked]). Returns `null` if all targets are disconnected.
  _RawWitness? findWitness(Uint8List cutMask, {Uint8List? extraBlocked}) {
    final stamp = ++_stamp;
    final hitTarget = _forwardSearch(cutMask, extraBlocked, stamp);
    if (hitTarget == -1) return null;
    return _backtrackWitness(hitTarget, stamp);
  }

  /// Fast connectivity check inside the cone without allocating witness lists.
  bool reachesAnyTarget(Uint8List cutMask) =>
      _forwardSearch(cutMask, null, ++_stamp) != -1;

  int _forwardSearch(Uint8List cutMask, Uint8List? extraBlocked, int stamp) {
    _resetConeAndGates();
    final (hitRoot, initialTail) = _seedConeRoots(stamp);
    if (hitRoot != -1) return hitRoot;

    final targetMask = _cone.targetMask;
    final outOffsets = _cone.outOffsets;
    final outEdgeIds = _cone.outEdgeIds;
    var head = 0;
    var tail = initialTail;

    while (head < tail) {
      final u = _queue[head++];
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var i = start; i < end; i++) {
        final e = outEdgeIds[i];
        if (cutMask[e] != 0 || (extraBlocked != null && extraBlocked[e] != 0)) {
          continue;
        }
        final fired = _tryFireConeEdge(e, stamp, tail);
        if (fired == -1) continue;
        _queue[tail++] = fired;
        if (targetMask[fired] != 0) return fired;
      }
    }
    return -1;
  }

  void _resetConeAndGates() {
    final isAnd = _solver._isAndGate;
    final inDeg = _solver._inDegree;
    for (var i = 0; i < _cone.coneNodes.length; i++) {
      final node = _cone.coneNodes[i];
      if (isAnd[node] != 0) {
        final deg = inDeg[node];
        _andRem[node] = deg > 0 ? deg : -1;
      }
    }
  }

  (int hitTarget, int tail) _seedConeRoots(int stamp) {
    final targetMask = _cone.targetMask;
    var tail = 0;
    for (var i = 0; i < _cone.coneRoots.length; i++) {
      final root = _cone.coneRoots[i];
      _reachStamp[root] = stamp;
      _orderOfNode[root] = tail;
      _queue[tail++] = root;
      if (targetMask[root] != 0) return (root, tail);
    }
    return (-1, tail);
  }

  int _tryFireConeEdge(int e, int stamp, int order) {
    final v = _solver._edgeTo[e];
    if (_reachStamp[v] == stamp) return -1;
    if (_solver._isAndGate[v] == 0) {
      _reachStamp[v] = stamp;
      _orPredEdge[v] = e;
      _orderOfNode[v] = order;
      return v;
    }
    if (--_andRem[v] != 0) return -1;
    _reachStamp[v] = stamp;
    _orderOfNode[v] = order;
    return v;
  }

  _RawWitness _backtrackWitness(int targetNodeId, int stamp) {
    final isRoot = _solver._isRoot;
    final isAnd = _solver._isAndGate;
    final inOffsets = _solver.graph.inOffsets;
    final inEdgeIds = _solver.graph.inEdgeIds;

    _traceStamp[targetNodeId] = stamp;
    _traceStack[0] = targetNodeId;
    var sp = 1;

    final nodes = <int>[];
    final edges = <int>[];

    while (sp > 0) {
      final cur = _traceStack[--sp];
      nodes.add(cur);
      if (isRoot[cur] != 0) continue;
      if (isAnd[cur] == 0) {
        sp = _recordBacktrackEdge(_orPredEdge[cur], edges, stamp, sp);
        continue;
      }
      final start = inOffsets[cur];
      final end = inOffsets[cur + 1];
      for (var i = start; i < end; i++) {
        sp = _recordBacktrackEdge(inEdgeIds[i], edges, stamp, sp);
      }
    }

    // Order witness nodes and edges topologically by Kahn firing order.
    nodes.sort((a, b) => _orderOfNode[a].compareTo(_orderOfNode[b]));
    edges.sort(
      (a, b) => _orderOfNode[_solver._edgeTo[a]].compareTo(
        _orderOfNode[_solver._edgeTo[b]],
      ),
    );
    return _RawWitness(
      targetNodeId: targetNodeId,
      nodeIds: nodes,
      edgeIds: edges,
    );
  }

  int _recordBacktrackEdge(int edgeId, List<int> edges, int stamp, int sp) {
    edges.add(edgeId);
    final pred = _solver._edgeFrom[edgeId];
    if (_traceStamp[pred] != stamp) {
      _traceStamp[pred] = stamp;
      _traceStack[sp++] = pred;
    }
    return sp;
  }
}

/// Reusable reachability checker operating strictly inside the backward cone
/// of preserved nodes so cut-set search skips cuts that disconnect any
/// preserved node.
final class _PreservedChecker {
  final RetainerSolver solver;
  final Uint8List inConeMask;
  final Uint8List preservedMask;
  final int preservedCount;
  final Int32List coneRoots;
  final Int32List coneAndGates;
  final Int32List outOffsets;
  final Int32List outEdgeIds;

  final Int32List _reachStamp;
  final Int32List _andRem;
  final Int32List _queue;

  int _stamp = 0;

  _PreservedChecker({
    required this.solver,
    required this.inConeMask,
    required this.preservedMask,
    required this.preservedCount,
    required int coneNodeCount,
    required this.coneRoots,
    required this.coneAndGates,
    required this.outOffsets,
    required this.outEdgeIds,
  }) : _reachStamp = Int32List(solver._n),
       _andRem = Int32List(solver._n),
       _queue = Int32List(coneNodeCount);

  bool canAffect(int edgeId) => inConeMask[solver._edgeTo[edgeId]] != 0;

  bool breaksAnyPreserved(Uint8List cutMask) {
    final stamp = ++_stamp;
    _resetAndGates();
    var (tail, reached) = _seedRoots(stamp);
    var head = 0;

    while (head < tail) {
      final u = _queue[head++];
      final start = outOffsets[u];
      final end = outOffsets[u + 1];
      for (var i = start; i < end; i++) {
        final e = outEdgeIds[i];
        if (cutMask[e] != 0) continue;
        final v = solver._edgeTo[e];
        if (!_tryFire(v, stamp)) continue;
        _queue[tail++] = v;
        if (preservedMask[v] != 0) reached++;
      }
    }
    return reached < preservedCount;
  }

  void _resetAndGates() {
    final inDeg = solver._inDegree;
    for (var i = 0; i < coneAndGates.length; i++) {
      final gate = coneAndGates[i];
      final deg = inDeg[gate];
      _andRem[gate] = deg > 0 ? deg : -1;
    }
  }

  (int tail, int reached) _seedRoots(int stamp) {
    var tail = 0;
    var reached = 0;
    for (var i = 0; i < coneRoots.length; i++) {
      final root = coneRoots[i];
      _reachStamp[root] = stamp;
      _queue[tail++] = root;
      if (preservedMask[root] != 0) reached++;
    }
    return (tail, reached);
  }

  bool _tryFire(int v, int stamp) {
    if (_reachStamp[v] == stamp) return false;
    if (solver._isAndGate[v] != 0 && --_andRem[v] != 0) return false;
    _reachStamp[v] = stamp;
    return true;
  }
}

final class _ChainGroup {
  final SingleCutImpact head;
  int collapsedCount = 1;
  int? sinkEdgeId;
  int sinkNodeCount;
  int currentSpineEpoch;

  _ChainGroup(this.head, this.currentSpineEpoch)
    : sinkNodeCount = head.freedNodeCount;

  bool isMajorityWeight(SingleCutImpact cand) {
    if (head.freedUnhitBytes > 0) {
      return cand.freedUnhitBytes * 2 > head.freedUnhitBytes;
    }
    if (head.freedTotalBytes > 0) {
      return cand.freedTotalBytes * 2 > head.freedTotalBytes;
    }
    return cand.freedNodeCount * 2 > head.freedNodeCount;
  }

  bool canAdvanceSpine(SingleCutImpact cand) =>
      cand.freedNodeCount < sinkNodeCount && isMajorityWeight(cand);

  void advanceSpine(SingleCutImpact cand, int epoch) {
    collapsedCount++;
    sinkNodeCount = cand.freedNodeCount;
    sinkEdgeId = cand.edgeId;
    currentSpineEpoch = epoch;
  }

  SingleCutImpact toImpact(RetainerGraph graph) {
    final sink = sinkEdgeId;
    if (collapsedCount <= 1 || sink == null) return head;
    return SingleCutImpact(
      edgeId: head.edgeId,
      freedNodeCount: head.freedNodeCount,
      freedTotalBytes: head.freedTotalBytes,
      freedUnhitBytes: head.freedUnhitBytes,
      freedTargetCount: head.freedTargetCount,
      collapsedChainCount: collapsedCount,
      chainSinkEdgeId: sink,
      chainSinkLabel: graph.nodes[graph.edges[sink].to].qualifiedLabel,
    );
  }
}

/// Iterative-deepening witness-guided hitting-set solver for bounded minimal
/// cut-sets (`k = 1..maxK`).
final class _CutSetSearcher {
  final RetainerSolver solver;
  final _BackwardCone cone;
  final Uint8List cuttableMask;
  final _PreservedChecker? preservedChecker;
  final int maxK;
  final int extraDepth;
  final int maxResults;
  final int maxSearchNodes;
  final int? _maxSearchMicros;

  final _ConeWitnessExtractor _extractor;
  final Uint8List _activeCut;
  final Uint8List _forbidden;
  final Uint8List _disjointScratch;
  final List<int> _currentCut = <int>[];
  final List<List<int>> _foundRawCuts = <List<int>>[];
  final List<List<int>> _rejectedCuts = <List<int>>[];
  Stopwatch? _stopwatch;

  int _searchNodes = 0;
  bool _truncated = false;

  _CutSetSearcher({
    required this.solver,
    required this.cone,
    required this.cuttableMask,
    required this.preservedChecker,
    required this.maxK,
    required this.extraDepth,
    required this.maxResults,
    required this.maxSearchNodes,
    required Duration? maxSearchTime,
  }) : _maxSearchMicros = maxSearchTime?.inMicroseconds,
       _extractor = _ConeWitnessExtractor(solver, cone),
       _activeCut = Uint8List(solver._m),
       _forbidden = Uint8List(solver._m),
       _disjointScratch = Uint8List(solver._m);

  CutSearchResult run(Set<int> activeTargets) {
    final levelCap = maxResults * 4 < 100 ? 100 : maxResults * 4;
    if (_maxSearchMicros != null) {
      _stopwatch = Stopwatch()..start();
    }
    int? minCutDepth;
    for (var depth = 1; depth <= maxK; depth++) {
      _searchAtDepth(depth, levelCap);
      if (_truncated || _foundRawCuts.length >= maxResults) break;
      if (minCutDepth == null && _foundRawCuts.isNotEmpty) {
        minCutDepth = depth;
      }
      if (minCutDepth != null && depth >= minCutDepth + extraDepth) break;
    }

    final scored = [for (final raw in _foundRawCuts) _scoreCutCandidate(raw)]
      ..sort(_compareCutSetCandidate);
    final trimmed = scored.length <= maxResults
        ? scored
        : scored.sublist(0, maxResults);

    return CutSearchResult(
      targetNodeIds: Set<int>.unmodifiable(activeTargets),
      cutSets: List<CutSetCandidate>.unmodifiable(trimmed),
      truncated: _truncated,
      searchNodesVisited: _searchNodes,
      coneNodeCount: cone.nodeCount,
      coneEdgeCount: cone.edgeCount,
    );
  }

  bool _isTimeExpired() {
    final maxMicros = _maxSearchMicros;
    final sw = _stopwatch;
    return maxMicros != null &&
        sw != null &&
        sw.elapsedMicroseconds >= maxMicros;
  }

  bool _isBudgetExhausted(int levelCap) {
    if (_truncated) return true;
    if (_foundRawCuts.length >= levelCap ||
        ++_searchNodes > maxSearchNodes ||
        _isTimeExpired()) {
      _truncated = true;
      return true;
    }
    return false;
  }

  void _searchAtDepth(int targetDepth, int levelCap) {
    if (_isBudgetExhausted(levelCap)) return;

    final remaining = targetDepth - _currentCut.length;
    final witness = _extractor.findWitness(_activeCut);
    if (witness == null) {
      _recordIfMinimal();
      return;
    }
    if (remaining == 0) return;

    final branchCandidates = _selectBestBranchEdges(witness, remaining);
    if (branchCandidates == null) return;

    _branchOnWitnessEdges(branchCandidates, targetDepth, levelCap);
  }

  void _branchOnWitnessEdges(
    List<int> branchCandidates,
    int targetDepth,
    int levelCap,
  ) {
    final addedForbidden = <int>[];
    for (final edgeId in branchCandidates) {
      if (_truncated) break;
      _activeCut[edgeId] = 1;
      _currentCut.add(edgeId);
      if (!_isSupersetOfKnownCut()) {
        if (_breaksPreservedIfAffected(edgeId)) {
          _rejectedCuts.add(List<int>.from(_currentCut));
        } else {
          _searchAtDepth(targetDepth, levelCap);
        }
      }
      _currentCut.removeLast();
      _activeCut[edgeId] = 0;

      _forbidden[edgeId] = 1;
      addedForbidden.add(edgeId);
    }
    for (final edgeId in addedForbidden) {
      _forbidden[edgeId] = 0;
    }
  }

  bool _breaksPreservedIfAffected(int edgeId) {
    final checker = preservedChecker;
    if (checker == null || !checker.canAffect(edgeId)) return false;
    return checker.breaksAnyPreserved(_activeCut);
  }

  /// Computes a greedy lower bound of pairwise-disjoint active witnesses and
  /// returns the selectable edges of the smallest discovered witness (or
  /// `null` when the lower bound exceeds [remaining] or an unbranchable
  /// witness is encountered).
  List<int>? _selectBestBranchEdges(_RawWitness first, int remaining) {
    final bestEdges = _selectableEdges(first);
    if (bestEdges.isEmpty) return null;
    if (remaining == 1) return _orderBranchEdges(bestEdges);

    final blockedList = <int>[];
    _markDisjointBlocked(bestEdges, blockedList);
    final result = _probeDisjointWitnesses(bestEdges, remaining, blockedList);
    for (final e in blockedList) {
      _disjointScratch[e] = 0;
    }
    return result == null ? null : _orderBranchEdges(result);
  }

  List<int>? _probeDisjointWitnesses(
    List<int> initialBest,
    int remaining,
    List<int> blockedList,
  ) {
    var bestEdges = initialBest;
    var disjointCount = 1;
    while (disjointCount <= remaining) {
      if (_isTimeExpired()) {
        _truncated = true;
        return null;
      }
      final next = _extractor.findWitness(
        _activeCut,
        extraBlocked: _disjointScratch,
      );
      if (next == null) return bestEdges;
      final nextEdges = _selectableEdges(next);
      if (nextEdges.isEmpty || ++disjointCount > remaining) return null;
      if (nextEdges.length < bestEdges.length) bestEdges = nextEdges;
      _markDisjointBlocked(nextEdges, blockedList);
    }
    return bestEdges;
  }

  void _markDisjointBlocked(List<int> edges, List<int> blockedList) {
    for (final e in edges) {
      _disjointScratch[e] = 1;
      blockedList.add(e);
    }
  }

  List<int> _selectableEdges(_RawWitness witness) {
    final result = <int>[];
    for (final e in witness.edgeIds) {
      if (cuttableMask[e] != 0 && _forbidden[e] == 0 && _activeCut[e] == 0) {
        result.add(e);
      }
    }
    return result;
  }

  List<int> _orderBranchEdges(List<int> edges) =>
      List<int>.from(edges)..sort(_compareBranchEdge);

  int _compareBranchEdge(int a, int b) {
    final checker = preservedChecker;
    if (checker != null) {
      final byCold = (checker.canAffect(a) ? 1 : 0).compareTo(
        checker.canAffect(b) ? 1 : 0,
      );
      if (byCold != 0) return byCold;
    }
    final byCross = (solver.graph.edges[b].isCrossPackage ? 1 : 0).compareTo(
      solver.graph.edges[a].isCrossPackage ? 1 : 0,
    );
    if (byCross != 0) return byCross;
    final order = solver._baseline().firingOrder;
    final byDepth = order[solver._edgeTo[b]].compareTo(
      order[solver._edgeTo[a]],
    );
    return byDepth != 0 ? byDepth : a.compareTo(b);
  }

  bool _isSupersetOfKnownCut() =>
      _isSupersetOfAny(_foundRawCuts) || _isSupersetOfAny(_rejectedCuts);

  bool _isSupersetOfAny(List<List<int>> cuts) {
    for (final existing in cuts) {
      if (existing.length > _currentCut.length) continue;
      if (_containsAll(existing)) return true;
    }
    return false;
  }

  bool _containsAll(List<int> subset) {
    for (final e in subset) {
      if (_activeCut[e] == 0) return false;
    }
    return true;
  }

  void _recordIfMinimal() {
    if (_isSupersetOfKnownCut()) return;
    if (!_verifyExactMinimality()) return;
    final sorted = List<int>.from(_currentCut)..sort();
    _foundRawCuts.add(sorted);
  }

  bool _verifyExactMinimality() {
    for (var i = 0; i < _currentCut.length; i++) {
      final removed = _currentCut[i];
      _activeCut[removed] = 0;
      final stillBlocked = !_extractor.reachesAnyTarget(_activeCut);
      _activeCut[removed] = 1;
      if (stillBlocked) return false;
    }
    return true;
  }

  CutSetCandidate _scoreCutCandidate(List<int> sortedCut) {
    final cf = solver.simulateCut(sortedCut.toSet());
    return CutSetCandidate(
      cutEdgeIds: List<int>.unmodifiable(sortedCut),
      freedNodeCount: cf.freedNodeCount,
      freedTotalBytes: cf.freedTotalBytes,
      freedUnhitBytes: cf.freedUnhitBytes,
      packageBreakdown: cf.packageBreakdown,
    );
  }
}

void _accumulatePackage(
  Map<String, _PkgAccum> pkgCounts,
  RetainerNode node,
  int totalBytes,
  int unhitBytes,
) {
  final pkg = node.packageName;
  if (pkg == null && totalBytes == 0 && unhitBytes == 0) return;
  final key = pkg ?? '<unknown>';
  final accum = pkgCounts.putIfAbsent(key, _PkgAccum.new);
  accum.nodeCount++;
  accum.totalBytes += totalBytes;
  accum.unhitBytes += unhitBytes;
}

List<PackageImpact> _finalizePackageBreakdown(Map<String, _PkgAccum> accum) {
  final list = [
    for (final MapEntry(:key, :value) in accum.entries)
      PackageImpact(
        packageName: key,
        freedNodeCount: value.nodeCount,
        freedTotalBytes: value.totalBytes,
        freedUnhitBytes: value.unhitBytes,
      ),
  ]..sort(_comparePackageImpact);
  return List<PackageImpact>.unmodifiable(list);
}

int _comparePackageImpact(PackageImpact a, PackageImpact b) {
  final byUnhit = b.freedUnhitBytes.compareTo(a.freedUnhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.freedTotalBytes.compareTo(a.freedTotalBytes);
  if (byTotal != 0) return byTotal;
  final byNodes = b.freedNodeCount.compareTo(a.freedNodeCount);
  if (byNodes != 0) return byNodes;
  return a.packageName.compareTo(b.packageName);
}

int _compareSingleCutImpact(SingleCutImpact a, SingleCutImpact b) {
  final byUnhit = b.freedUnhitBytes.compareTo(a.freedUnhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.freedTotalBytes.compareTo(a.freedTotalBytes);
  if (byTotal != 0) return byTotal;
  final byNodes = b.freedNodeCount.compareTo(a.freedNodeCount);
  if (byNodes != 0) return byNodes;
  return a.edgeId.compareTo(b.edgeId);
}

int _compareCutSetCandidate(CutSetCandidate a, CutSetCandidate b) {
  final byK = a.cutSize.compareTo(b.cutSize);
  if (byK != 0) return byK;
  final byUnhit = b.freedUnhitBytes.compareTo(a.freedUnhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.freedTotalBytes.compareTo(a.freedTotalBytes);
  if (byTotal != 0) return byTotal;
  final byNodes = b.freedNodeCount.compareTo(a.freedNodeCount);
  if (byNodes != 0) return byNodes;
  for (var i = 0; i < a.cutEdgeIds.length; i++) {
    final cmp = a.cutEdgeIds[i].compareTo(b.cutEdgeIds[i]);
    if (cmp != 0) return cmp;
  }
  return 0;
}

Map<String, Object?> _edgeSummaryJson(RetainerGraph graph, RetainerEdge edge) {
  final fromNode = graph.nodes[edge.from];
  final toNode = graph.nodes[edge.to];
  return {
    'id': edge.id,
    'from': edge.from,
    'fromKey': fromNode.key,
    'fromLabel': fromNode.displayLabel,
    'fromQualifiedLabel': fromNode.qualifiedLabel,
    if (fromNode.packageName != null) 'fromPackage': fromNode.packageName,
    'to': edge.to,
    'toKey': toNode.key,
    'toLabel': toNode.displayLabel,
    'toQualifiedLabel': toNode.qualifiedLabel,
    if (toNode.packageName != null) 'toPackage': toNode.packageName,
    'kind': edge.kind.wireName,
    'isCrossPackage': edge.isCrossPackage,
    if (edge.sourceLocation != null) 'sourceLocation': edge.sourceLocation,
  };
}
