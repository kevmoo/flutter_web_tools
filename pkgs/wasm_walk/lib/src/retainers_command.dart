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

import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:args/command_runner.dart';
import 'package:io/io.dart';

import 'kernel_retainer_parser.dart';
import 'manifest.dart';
import 'retainer_graph.dart';
import 'retainer_join.dart';
import 'retainer_solver.dart';

/// CLI subcommand implementing `wasm_walk retainers`.
final class RetainersCommand extends Command<int> {
  final StringSink _out;

  /// Creates a [RetainersCommand] writing output to [_out].
  RetainersCommand(this._out) {
    argParser
      ..addOption(
        'kernel',
        abbr: 'k',
        mandatory: true,
        help: 'Path to post-TFA Kernel dump (--dump-kernel-after-tfa).',
      )
      ..addOption(
        'manifest',
        abbr: 'm',
        help:
            'Optional path to probe_manifest.json for Wasm byte attribution '
            '(omit for unweighted structural analysis).',
      )
      ..addMultiOption(
        'hits',
        splitCommas: false,
        help:
            'Path(s) to captured __cov bitmap snapshot (.bin). Repeat to '
            'union multiple walk epochs; requires --manifest.',
      )
      ..addMultiOption(
        'target',
        abbr: 't',
        splitCommas: false,
        help:
            'Target package URI, library URI, class, or member pattern to '
            'compute minimal cut-sets and witness chains for. Repeatable.',
      )
      ..addOption(
        'max-k',
        defaultsTo: '5',
        help: 'Maximum cut-set cardinality k to search in --target mode.',
      )
      ..addOption(
        'extra-depth',
        defaultsTo: '0',
        help:
            'Additional cut-set depth beyond minimum cardinality k_min to '
            'explore in --target mode.',
      )
      ..addOption(
        'max-time',
        defaultsTo: '15',
        help:
            'Wall-clock search time budget in seconds for --target mode '
            '(0 disables the timeout).',
      )
      ..addOption(
        'policy',
        defaultsTo: 'boundary',
        allowed: const ['boundary', 'cross-package', 'all'],
        help: 'Cuttable edge policy preset.',
      )
      ..addFlag(
        'cold-only',
        negatable: false,
        help:
            'Restrict cut candidates to edges that do not sever runtime-hit '
            'nodes (requires --manifest and --hits).',
      )
      ..addFlag(
        'raw-chains',
        negatable: false,
        help:
            'Disable linear dominator-chain collapsing in overview single-cut '
            'rankings.',
      )
      ..addMultiOption(
        'cut',
        help:
            'Counterfactual simulation mode: edge ID(s) or '
            '<pkg>:<from>-><to> spec(s) to remove (comma-separated or '
            'repeatable).',
      )
      ..addOption(
        'top',
        defaultsTo: '15',
        help: 'Maximum ranked entries to display in output.',
      )
      ..addFlag(
        'json',
        negatable: false,
        help: 'Emit machine-readable JSON output to stdout.',
      );
  }

  @override
  String get name => 'retainers';

  @override
  String get description =>
      'Analyze post-TFA Kernel retainer graphs, single-cut blockers, '
      'minimal cut-sets, and counterfactual cuts.';

  @override
  int run() {
    final ctx = _loadContext();
    final args = argResults!;
    final targetPatterns = args.multiOption('target');
    final cutSpecs = args.multiOption('cut');

    if (cutSpecs.isNotEmpty) {
      _runCutMode(ctx, cutSpecs, targetPatterns);
    } else if (targetPatterns.isNotEmpty) {
      _runTargetMode(ctx, targetPatterns);
    } else {
      _runOverviewMode(ctx);
    }
    return ExitCode.success.code;
  }

  _RetainerContext _loadContext() {
    final args = argResults!;
    final kernelPath = args.option('kernel')!;
    final manifestPath = args.option('manifest');
    final hitPaths = args.multiOption('hits');
    final coldOnly = args.flag('cold-only');
    if (hitPaths.isNotEmpty && manifestPath == null) {
      usageException('Option --hits requires --manifest.');
    }
    if (coldOnly && (manifestPath == null || hitPaths.isEmpty)) {
      usageException('Option --cold-only requires both --manifest and --hits.');
    }

    final maxK = _parseIntOption(args.option('max-k')!, 'max-k', min: 1);
    final extraDepth = _parseIntOption(
      args.option('extra-depth')!,
      'extra-depth',
      min: 0,
    );
    final maxTimeSec = _parseIntOption(
      args.option('max-time')!,
      'max-time',
      min: 0,
    );
    final top = _parseIntOption(args.option('top')!, 'top', min: 0);
    final basePolicy = CutPolicy.fromName(args.option('policy')!);
    final parsed = parseKernelRetainerFile(kernelPath);

    final joinResult = _maybeJoinManifest(parsed, manifestPath, hitPaths);
    final graph = joinResult?.graph ?? parsed.graph;
    final solver = RetainerSolver(graph);
    final preservedNodes = coldOnly
        ? _collectReachableHitNodes(graph, solver)
        : const <int>{};
    final policy = coldOnly
        ? basePolicy.copyWith(
            name: '${basePolicy.name}+cold-only',
            excludedToNodes: _computeHotNodes(graph, solver),
          )
        : basePolicy;

    return _RetainerContext(
      parseResult: parsed,
      graph: graph,
      solver: solver,
      joinResult: joinResult,
      policy: policy,
      coldOnly: coldOnly,
      rawChains: args.flag('raw-chains'),
      preservedNodes: preservedNodes,
      maxK: maxK,
      extraDepth: extraDepth,
      maxSearchTime: maxTimeSec == 0 ? null : Duration(seconds: maxTimeSec),
      top: top,
      asJson: args.flag('json'),
    );
  }

  int _parseIntOption(String raw, String optionName, {required int min}) {
    final value = int.tryParse(raw);
    if (value == null || value < min) {
      usageException(
        'Expected an integer >= $min for --$optionName, got "$raw".',
      );
    }
    return value;
  }

  RetainerJoinResult? _maybeJoinManifest(
    KernelParseResult parsed,
    String? manifestPath,
    List<String> hitPaths,
  ) {
    if (manifestPath == null) return null;
    final manifest = ProbeManifest.decodeJson(
      _readRequiredFile(manifestPath).readAsStringSync(),
    );
    final bitmaps = hitPaths.isEmpty
        ? null
        : [
            for (final path in hitPaths)
              _readRequiredFile(path).readAsBytesSync(),
          ];
    return joinProbeManifestWithRetainerGraph(
      parsed.graph,
      manifest,
      hitBitmaps: bitmaps,
      memberFileUris: parsed.memberFileUris,
    );
  }

  void _runOverviewMode(_RetainerContext ctx) {
    final solver = ctx.solver;
    final reach = solver.computeReachable();
    final dom = solver.computeDominators();
    final singleCuts = solver.rankSingleCuts(
      policy: ctx.policy,
      limit: ctx.top,
      collapseChains: !ctx.rawChains,
      zeroHitOnly: ctx.coldOnly,
    );
    final topPackages = _aggregateReachableScopes(
      ctx.graph,
      reach,
      byLibrary: false,
      limit: ctx.top,
    );
    final topLibraries = _aggregateReachableScopes(
      ctx.graph,
      reach,
      byLibrary: true,
      limit: ctx.top,
    );

    if (ctx.asJson) {
      _writeJson({
        'mode': 'overview',
        'weighted': ctx.weighted,
        'policy': ctx.policy.name,
        'collapseChains': !ctx.rawChains,
        'graph': _graphSummaryJson(ctx.parseResult, ctx.graph, reach),
        'dominators': {
          'sccCount': dom.sccCount,
          'nonTrivialSccCount': dom.nonTrivialSccCount,
        },
        if (ctx.joinResult != null) 'join': ctx.joinResult!.stats.toJson(),
        'singleCuts': [for (final cut in singleCuts) cut.toJson(ctx.graph)],
        'topPackages': [for (final pkg in topPackages) pkg.toJson()],
        'topLibraries': [for (final lib in topLibraries) lib.toJson()],
      });
      return;
    }

    _writeHeader(ctx, reach, dom: dom);
    _writeSingleCutsSection(ctx, singleCuts);
    _writeScopesSection('Top cold packages', topPackages, ctx.weighted);
    _writeScopesSection('Top cold libraries', topLibraries, ctx.weighted);
  }

  void _runTargetMode(_RetainerContext ctx, List<String> patterns) {
    final solver = ctx.solver;
    final reach = solver.computeReachable();
    final targetNodes = _matchTargetPatterns(ctx.graph, patterns);
    final targetStats = _computeTargetStats(ctx.graph, targetNodes, reach);
    final searchLimit = math.max(ctx.top, 20);
    final search = targetNodes.isEmpty
        ? const CutSearchResult(
            targetNodeIds: {},
            cutSets: [],
            alreadyUnreachable: true,
          )
        : solver.findMinimalCutSets(
            targetNodes,
            policy: ctx.policy,
            preservedNodes: ctx.preservedNodes,
            maxK: ctx.maxK,
            extraDepth: ctx.extraDepth,
            maxResults: searchLimit,
            maxSearchTime: ctx.maxSearchTime,
          );
    final witnessLimit = ctx.top == 0 ? 0 : math.min(5, ctx.top);
    final witnesses = targetNodes.isEmpty
        ? const <RetentionWitness>[]
        : solver.explainTargets(targetNodes, maxWitnesses: witnessLimit);

    if (ctx.asJson) {
      _writeJson({
        'mode': 'target',
        'weighted': ctx.weighted,
        'policy': ctx.policy.name,
        'maxK': ctx.maxK,
        'extraDepth': ctx.extraDepth,
        'maxTimeSeconds': ctx.maxSearchTime?.inSeconds ?? 0,
        'targets': patterns,
        'targetStats': targetStats,
        'graph': _graphSummaryJson(ctx.parseResult, ctx.graph, reach),
        if (ctx.joinResult != null) 'join': ctx.joinResult!.stats.toJson(),
        'search': search.toJson(ctx.graph),
        'witnesses': [for (final w in witnesses) w.toJson(ctx.graph)],
      });
      return;
    }

    _writeHeader(ctx, reach);
    _writeTargetSummary(ctx, patterns, targetStats, search);
    _writeCutSetsSection(ctx, search);
    _writeWitnessesSection(ctx.graph, witnesses);
  }

  void _runCutMode(
    _RetainerContext ctx,
    List<String> cutSpecs,
    List<String> targetPatterns,
  ) {
    final solver = ctx.solver;
    final resolved = _resolveCutSpecs(ctx.graph, cutSpecs);
    final reach = solver.computeReachable();
    final result = solver.simulateCut(resolved.edgeIds);
    final targetCheck = targetPatterns.isEmpty
        ? null
        : _evaluateCutAgainstTargets(
            ctx.graph,
            solver,
            resolved.edgeIds,
            targetPatterns,
          );

    if (ctx.asJson) {
      _writeJson({
        'mode': 'cut',
        'weighted': ctx.weighted,
        'graph': _graphSummaryJson(ctx.parseResult, ctx.graph, reach),
        if (ctx.joinResult != null) 'join': ctx.joinResult!.stats.toJson(),
        if (resolved.warnings.isNotEmpty)
          'cutWarnings': [for (final w in resolved.warnings) w.toJson()],
        'counterfactual': result.toJson(ctx.graph),
        'targetCheck': ?targetCheck,
      });
      return;
    }

    _writeHeader(ctx, reach);
    _writeCounterfactualText(ctx, result, resolved.warnings, targetCheck);
  }

  _ResolvedCutSpecs _resolveCutSpecs(RetainerGraph graph, List<String> specs) {
    final ids = <int>{};
    final warnings = <_CutDisambiguationWarning>[];
    for (final raw in specs) {
      final spec = raw.trim();
      if (spec.isEmpty) continue;
      final matched = _matchSingleCutSpec(graph, spec);
      if (matched.isEmpty) {
        usageException('No graph edge matched --cut spec "$spec".');
      }
      ids.addAll(matched);
      final warning = _checkCrossPackageAmbiguity(graph, spec, matched);
      if (warning != null) warnings.add(warning);
    }
    if (ids.isEmpty) {
      usageException('Option --cut requires at least one edge spec.');
    }
    return _ResolvedCutSpecs(ids, warnings);
  }

  Set<int> _matchSingleCutSpec(RetainerGraph graph, String spec) {
    final parsedId = int.tryParse(spec);
    if (parsedId != null) {
      if (parsedId < 0 || parsedId >= graph.edgeCount) {
        usageException(
          'Edge ID $parsedId out of range (0..${graph.edgeCount - 1}).',
        );
      }
      return {parsedId};
    }

    final arrow = spec.indexOf('->');
    if (arrow != -1) {
      final fromNeedle = spec.substring(0, arrow).trim().toLowerCase();
      final toNeedle = spec.substring(arrow + 2).trim().toLowerCase();
      return _matchArrowCutSpec(graph, fromNeedle, toNeedle);
    }

    final needle = spec.toLowerCase();
    return {
      for (final edge in graph.edges)
        if (graph
            .describeEdge(edge, includePackage: true)
            .toLowerCase()
            .contains(needle))
          edge.id,
    };
  }

  Set<int> _matchArrowCutSpec(
    RetainerGraph graph,
    String fromNeedle,
    String toNeedle,
  ) {
    if (fromNeedle.isEmpty || toNeedle.isEmpty) {
      usageException('Invalid --cut arrow spec: expected <from>-><to>.');
    }
    final matched = <int>{};
    for (final edge in graph.edges) {
      if (_nodeMatchesNeedle(graph.nodes[edge.from], fromNeedle) &&
          _nodeMatchesNeedle(graph.nodes[edge.to], toNeedle)) {
        matched.add(edge.id);
      }
    }
    return matched;
  }

  void _writeJson(Map<String, Object?> payload) {
    _out.writeln(const JsonEncoder.withIndent('  ').convert(payload));
  }

  void _writeHeader(
    _RetainerContext ctx,
    ReachabilityResult reach, {
    DominatorResult? dom,
  }) {
    final g = ctx.graph;
    final stats = ctx.parseResult.stats;
    _out.writeln(
      'Retainer graph: ${reach.reachableNodeCount} / ${g.nodeCount} nodes '
      'reachable, ${g.edgeCount} edges, ${g.andGateCount} AND-gates '
      '(${stats.libraryCount} libs, ${stats.parseDurationMs} ms parse)',
    );
    if (dom != null) {
      _out.writeln(
        'SCCs: ${dom.sccCount} total (${dom.nonTrivialSccCount} cyclic) | '
        'Policy: ${ctx.policy.name}',
      );
    }
    final join = ctx.joinResult;
    if (join != null) {
      _out.writeln(join.stats.formatSummary());
    } else {
      _out.writeln(
        'Weights: structural (unweighted; pass --manifest for Wasm byte '
        'attribution)',
      );
    }
  }

  void _writeSingleCutsSection(
    _RetainerContext ctx,
    List<SingleCutImpact> cuts,
  ) {
    if (cuts.isEmpty) {
      _out.writeln(
        '\nNo single-cut (k = 1) blockers found under '
        'policy "${ctx.policy.name}".',
      );
      return;
    }
    _out.writeln(
      '\nTop single-cut blockers (k = 1, policy: ${ctx.policy.name}):',
    );
    for (var i = 0; i < cuts.length; i++) {
      final cut = cuts[i];
      final edge = ctx.graph.edges[cut.edgeId];
      final metric = _formatImpactMetric(
        unhitBytes: cut.freedUnhitBytes,
        totalBytes: cut.freedTotalBytes,
        nodeCount: cut.freedNodeCount,
        weighted: ctx.weighted,
      );
      final crossTag = edge.isCrossPackage ? ' [cross-pkg]' : '';
      final chainTag = _formatChainTag(cut);
      final rank = (i + 1).toString().padLeft(2);
      final edgeDesc = ctx.graph.describeEdge(edge, includePackage: true);
      _out.writeln(
        '  $rank. [edge #${edge.id}] $metric$crossTag: $edgeDesc$chainTag',
      );
    }
  }

  void _writeScopesSection(
    String title,
    List<_ScopeStats> scopes,
    bool weighted,
  ) {
    if (scopes.isEmpty) return;
    _out.writeln('\n$title:');
    for (final scope in scopes) {
      if (weighted) {
        _out.writeln(
          '  ${scope.unhitBytes.toString().padLeft(8)} B unhit / '
          '${scope.totalBytes.toString().padLeft(8)} B total '
          '(${scope.memberCount} members)  ${scope.name}',
        );
      } else {
        _out.writeln(
          '  ${scope.memberCount.toString().padLeft(5)} members  ${scope.name}',
        );
      }
    }
  }

  void _writeTargetSummary(
    _RetainerContext ctx,
    List<String> patterns,
    Map<String, Object?> stats,
    CutSearchResult search,
  ) {
    final matched = stats['matchedNodeCount'] as int;
    final reachable = stats['reachableNodeCount'] as int;
    final unhit = stats['reachableUnhitBytes'] as int;
    final total = stats['reachableTotalBytes'] as int;
    final weightNote = ctx.weighted ? ', $unhit B unhit / $total B total' : '';
    _out.writeln(
      '\nTarget(s): ${patterns.join(', ')} -> $reachable / $matched reachable '
      'nodes$weightNote',
    );
    if (matched == 0) {
      _out.writeln('  No matching nodes found (target absent from TFA graph).');
      return;
    }
    final timeLabel = ctx.maxSearchTime == null
        ? 'unlimited'
        : '${ctx.maxSearchTime!.inSeconds}s';
    _out.writeln(
      '  Retainer cone: ${search.coneNodeCount} nodes, '
      '${search.coneEdgeCount} edges | '
      'Policy: ${ctx.policy.name}, max-k: ${ctx.maxK}, '
      'extra-depth: ${ctx.extraDepth}, max-time: $timeLabel',
    );
  }

  void _writeCutSetsSection(_RetainerContext ctx, CutSearchResult search) {
    if (search.alreadyUnreachable) {
      _out.writeln(
        '\nTarget nodes are already unreachable from program roots.',
      );
      return;
    }
    if (search.uncuttable) {
      final hint = ctx.coldOnly
          ? 'retained via runtime-hit nodes (--cold-only), roots, or '
                'non-cuttable edges; omit --cold-only or try --policy all'
          : 'retained via root/entry-point or non-cuttable edges; try '
                '--policy all to inspect';
      _out.writeln(
        '\nTarget is uncuttable under policy "${ctx.policy.name}" ($hint).',
      );
      return;
    }
    if (search.cutSets.isEmpty) {
      final trunc = search.truncated ? ' (search budget reached)' : '';
      _out.writeln('\nNo minimal cut-set found within k <= ${ctx.maxK}$trunc.');
      return;
    }

    final shown = search.cutSets.take(ctx.top).toList();
    final trunc = search.truncated ? ' (truncated at search budget)' : '';
    _out.writeln(
      '\nMinimal cut-sets (showing ${shown.length} of '
      '${search.cutSets.length}$trunc):',
    );
    for (var i = 0; i < shown.length; i++) {
      _writeSingleCutSet(ctx, i + 1, shown[i]);
    }
  }

  void _writeSingleCutSet(
    _RetainerContext ctx,
    int rank,
    CutSetCandidate candidate,
  ) {
    final metric = _formatImpactMetric(
      unhitBytes: candidate.freedUnhitBytes,
      totalBytes: candidate.freedTotalBytes,
      nodeCount: candidate.freedNodeCount,
      weighted: ctx.weighted,
    );
    final perCut = ctx.weighted
        ? ', ${candidate.bytesPerCut.toStringAsFixed(0)} B/cut'
        : '';
    _out.writeln('  [$rank] k=${candidate.cutSize} | $metric$perCut');
    for (final edgeId in candidate.cutEdgeIds) {
      final edge = ctx.graph.edges[edgeId];
      final crossTag = edge.isCrossPackage ? ' [cross-pkg]' : '';
      final edgeDesc = ctx.graph.describeEdge(edge, includePackage: true);
      _out.writeln('      - [edge #${edge.id}] $edgeDesc$crossTag');
    }
  }

  void _writeWitnessesSection(
    RetainerGraph graph,
    List<RetentionWitness> witnesses,
  ) {
    if (witnesses.isEmpty) return;
    _out.writeln('\nSample retention witnesses (${witnesses.length}):');
    for (var i = 0; i < witnesses.length; i++) {
      final w = witnesses[i];
      final label = graph.nodes[w.targetNodeId].qualifiedLabel;
      final andTag = w.andGateNodeIds.isEmpty
          ? ''
          : ' [${w.andGateNodeIds.length} AND-gate(s)]';
      final summary = _formatCompactWitness(graph, w);
      _out.writeln('  ${i + 1}. $label$andTag: $summary');
    }
  }

  void _writeCounterfactualText(
    _RetainerContext ctx,
    CounterfactualResult result,
    List<_CutDisambiguationWarning> warnings,
    Map<String, Object?>? targetCheck,
  ) {
    for (final w in warnings) {
      _out.writeln('\nWarning: ${w.formatMessage()}');
    }
    _out.writeln('\nCounterfactual cut (${result.cutEdgeIds.length} edge(s)):');
    for (final id in result.cutEdgeIds) {
      final edge = ctx.graph.edges[id];
      final edgeDesc = ctx.graph.describeEdge(edge, includePackage: true);
      _out.writeln('  - [edge #$id] $edgeDesc');
    }
    final metric = _formatImpactMetric(
      unhitBytes: result.freedUnhitBytes,
      totalBytes: result.freedTotalBytes,
      nodeCount: result.freedNodeCount,
      weighted: ctx.weighted,
    );
    _out.writeln(
      'Impact: $metric '
      '(reachable ${result.baselineReachableCount} -> '
      '${result.afterReachableCount})',
    );
    if (targetCheck != null) {
      _writeTargetCutCheck(targetCheck);
    }
    _writePackageBreakdown(result.packageBreakdown, ctx.top, ctx.weighted);
    _writeFreedMembers(ctx.graph, result.freedNodeIds, ctx.top, ctx.weighted);
  }

  void _writeTargetCutCheck(Map<String, Object?> check) {
    final before = check['reachableBefore'] as int;
    final after = check['reachableAfter'] as int;
    final freed = before - after;
    _out.writeln(
      'Target check: $freed / $before reachable target node(s) disconnected '
      '($after remaining)',
    );
  }

  void _writePackageBreakdown(
    List<PackageImpact> packages,
    int limit,
    bool weighted,
  ) {
    final shown = packages.take(limit).toList();
    if (shown.isEmpty) return;
    _out.writeln('\nFreed by package:');
    for (final pkg in shown) {
      final metric = _formatImpactMetric(
        unhitBytes: pkg.freedUnhitBytes,
        totalBytes: pkg.freedTotalBytes,
        nodeCount: pkg.freedNodeCount,
        weighted: weighted,
      );
      _out.writeln('  ${pkg.packageName}: $metric');
    }
  }

  void _writeFreedMembers(
    RetainerGraph graph,
    List<int> freedNodeIds,
    int limit,
    bool weighted,
  ) {
    final members = [
      for (final id in freedNodeIds)
        if (graph.nodes[id].kind == RetainerNodeKind.member) graph.nodes[id],
    ]..sort(_compareNodesByImpact);
    final shown = members.take(limit).toList();
    if (shown.isEmpty) return;
    _out.writeln('\nTop newly unreachable members:');
    for (final node in shown) {
      if (weighted) {
        _out.writeln(
          '  ${node.unhitBytes.toString().padLeft(7)} B unhit / '
          '${node.totalBytes.toString().padLeft(7)} B total  '
          '${node.displayLabel} (${node.libraryUri ?? node.key})',
        );
      } else {
        _out.writeln('  ${node.displayLabel} (${node.libraryUri ?? node.key})');
      }
    }
  }
}

final class _RetainerContext {
  final KernelParseResult parseResult;
  final RetainerGraph graph;
  final RetainerSolver solver;
  final RetainerJoinResult? joinResult;
  final CutPolicy policy;
  final bool coldOnly;
  final bool rawChains;
  final Set<int> preservedNodes;
  final int maxK;
  final int extraDepth;
  final Duration? maxSearchTime;
  final int top;
  final bool asJson;

  const _RetainerContext({
    required this.parseResult,
    required this.graph,
    required this.solver,
    required this.joinResult,
    required this.policy,
    required this.coldOnly,
    required this.rawChains,
    required this.preservedNodes,
    required this.maxK,
    required this.extraDepth,
    required this.maxSearchTime,
    required this.top,
    required this.asJson,
  });

  bool get weighted => joinResult != null;
}

final class _ResolvedCutSpecs {
  final Set<int> edgeIds;
  final List<_CutDisambiguationWarning> warnings;

  const _ResolvedCutSpecs(this.edgeIds, this.warnings);
}

final class _CutDisambiguationWarning {
  final String spec;
  final int matchedEdgeCount;
  final List<String> fromPackages;
  final List<String> toPackages;

  const _CutDisambiguationWarning({
    required this.spec,
    required this.matchedEdgeCount,
    required this.fromPackages,
    required this.toPackages,
  });

  String formatMessage() {
    final parts = <String>[
      if (fromPackages.length > 1) 'from: ${fromPackages.join(', ')}',
      if (toPackages.length > 1) 'to: ${toPackages.join(', ')}',
    ];
    return '--cut "$spec" matched $matchedEdgeCount edge(s) across multiple '
        'packages (${parts.join('; ')}). Qualify as <pkg>:<Symbol>-><target> '
        'or pass numeric edge IDs to scope to a single package.';
  }

  Map<String, Object?> toJson() => {
    'spec': spec,
    'matchedEdgeCount': matchedEdgeCount,
    'fromPackages': fromPackages,
    'toPackages': toPackages,
    'message': formatMessage(),
  };
}

final class _ScopeStats {
  final String name;
  final int memberCount;
  final int totalBytes;
  final int unhitBytes;

  const _ScopeStats({
    required this.name,
    required this.memberCount,
    required this.totalBytes,
    required this.unhitBytes,
  });

  Map<String, Object?> toJson() => {
    'name': name,
    'memberCount': memberCount,
    'totalBytes': totalBytes,
    'unhitBytes': unhitBytes,
  };
}

File _readRequiredFile(String path) {
  final file = File(path);
  if (!file.existsSync()) {
    throw FileSystemException('File does not exist', path);
  }
  return file;
}

Map<String, Object?> _graphSummaryJson(
  KernelParseResult parsed,
  RetainerGraph graph,
  ReachabilityResult reach,
) => {
  'nodeCount': graph.nodeCount,
  'reachableNodeCount': reach.reachableNodeCount,
  'edgeCount': graph.edgeCount,
  'andGateCount': graph.andGateCount,
  'rootCount': graph.rootIds.length,
  'reachableTotalBytes': reach.reachableTotalBytes,
  'reachableUnhitBytes': reach.reachableUnhitBytes,
  if (parsed.mainMemberKey != null) 'mainMemberKey': parsed.mainMemberKey,
  'parseStats': parsed.stats.toJson(),
};

Set<int> _matchTargetPatterns(RetainerGraph graph, List<String> patterns) {
  final targets = <int>{};
  for (final pattern in patterns) {
    targets.addAll(graph.matchNodes(pattern));
  }
  return targets;
}

Map<String, Object?> _computeTargetStats(
  RetainerGraph graph,
  Set<int> targetNodes,
  ReachabilityResult reach,
) {
  var reachableCount = 0;
  var totalBytes = 0;
  var unhitBytes = 0;
  for (final id in targetNodes) {
    if (!reach.isReachable(id)) continue;
    reachableCount += 1;
    totalBytes += graph.nodes[id].totalBytes;
    unhitBytes += graph.nodes[id].unhitBytes;
  }
  return {
    'matchedNodeCount': targetNodes.length,
    'reachableNodeCount': reachableCount,
    'reachableTotalBytes': totalBytes,
    'reachableUnhitBytes': unhitBytes,
  };
}

Map<String, Object?> _evaluateCutAgainstTargets(
  RetainerGraph graph,
  RetainerSolver solver,
  Set<int> cutEdgeIds,
  List<String> targetPatterns,
) {
  final targets = _matchTargetPatterns(graph, targetPatterns);
  final beforeReach = solver.computeReachable();
  final afterReach = solver.computeReachable(cutEdges: cutEdgeIds);
  var beforeCount = 0;
  var afterCount = 0;
  for (final id in targets) {
    if (beforeReach.isReachable(id)) beforeCount += 1;
    if (afterReach.isReachable(id)) afterCount += 1;
  }
  final remainingWitnesses = afterCount == 0
      ? const <RetentionWitness>[]
      : solver.explainTargets(targets, cutEdges: cutEdgeIds, maxWitnesses: 3);
  return {
    'targets': targetPatterns,
    'matchedNodeCount': targets.length,
    'reachableBefore': beforeCount,
    'reachableAfter': afterCount,
    'fullyDisconnected': afterCount == 0,
    'remainingWitnesses': [for (final w in remainingWitnesses) w.toJson(graph)],
  };
}

List<_ScopeStats> _aggregateReachableScopes(
  RetainerGraph graph,
  ReachabilityResult reach, {
  required bool byLibrary,
  required int limit,
}) {
  if (limit <= 0) return const [];
  final buckets = <String, ({int count, int total, int unhit})>{};
  for (final node in graph.nodes) {
    if (node.kind != RetainerNodeKind.member || !reach.isReachable(node.id)) {
      continue;
    }
    final name = byLibrary
        ? (node.libraryUri ?? '<unknown>')
        : (node.packageName ?? '<unknown>');
    final prev = buckets[name];
    buckets[name] = (
      count: (prev?.count ?? 0) + 1,
      total: (prev?.total ?? 0) + node.totalBytes,
      unhit: (prev?.unhit ?? 0) + node.unhitBytes,
    );
  }

  final stats = [
    for (final MapEntry(:key, :value) in buckets.entries)
      _ScopeStats(
        name: key,
        memberCount: value.count,
        totalBytes: value.total,
        unhitBytes: value.unhit,
      ),
  ]..sort(_compareScopeStats);
  return stats.length <= limit ? stats : stats.sublist(0, limit);
}

int _compareScopeStats(_ScopeStats a, _ScopeStats b) {
  final byUnhit = b.unhitBytes.compareTo(a.unhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.totalBytes.compareTo(a.totalBytes);
  if (byTotal != 0) return byTotal;
  final byCount = b.memberCount.compareTo(a.memberCount);
  if (byCount != 0) return byCount;
  return a.name.compareTo(b.name);
}

int _compareNodesByImpact(RetainerNode a, RetainerNode b) {
  final byUnhit = b.unhitBytes.compareTo(a.unhitBytes);
  if (byUnhit != 0) return byUnhit;
  final byTotal = b.totalBytes.compareTo(a.totalBytes);
  if (byTotal != 0) return byTotal;
  return a.key.compareTo(b.key);
}

bool _nodeMatchesNeedle(RetainerNode node, String needle) =>
    node.key.toLowerCase().contains(needle) ||
    node.displayLabel.toLowerCase().contains(needle) ||
    node.qualifiedLabel.toLowerCase().contains(needle) ||
    (node.libraryUri?.toLowerCase().contains(needle) ?? false) ||
    (node.className?.toLowerCase().contains(needle) ?? false) ||
    (node.memberName?.toLowerCase().contains(needle) ?? false);

_CutDisambiguationWarning? _checkCrossPackageAmbiguity(
  RetainerGraph graph,
  String spec,
  Set<int> matchedEdgeIds,
) {
  if (int.tryParse(spec) != null || matchedEdgeIds.length <= 1) return null;
  final fromPkgs = <String>{};
  final toPkgs = <String>{};
  for (final id in matchedEdgeIds) {
    final edge = graph.edges[id];
    final fromPkg = graph.nodes[edge.from].packageName;
    final toPkg = graph.nodes[edge.to].packageName;
    if (fromPkg != null) fromPkgs.add(fromPkg);
    if (toPkg != null) toPkgs.add(toPkg);
  }
  if (fromPkgs.length <= 1 && toPkgs.length <= 1) return null;
  return _CutDisambiguationWarning(
    spec: spec,
    matchedEdgeCount: matchedEdgeIds.length,
    fromPackages: fromPkgs.toList()..sort(),
    toPackages: toPkgs.toList()..sort(),
  );
}

String _formatChainTag(SingleCutImpact cut) {
  if (cut.collapsedChainCount <= 1) return '';
  final sink = cut.chainSinkLabel;
  if (sink == null || sink.isEmpty) {
    return ' (chain of ${cut.collapsedChainCount} edges)';
  }
  return ' (chain of ${cut.collapsedChainCount} edges -> $sink)';
}

String _formatImpactMetric({
  required int unhitBytes,
  required int totalBytes,
  required int nodeCount,
  required bool weighted,
}) {
  if (!weighted) return 'frees $nodeCount node(s)';
  final hitBytes = totalBytes - unhitBytes;
  return 'frees $unhitBytes B unhit '
      '($hitBytes B hit, $totalBytes B total, $nodeCount node(s))';
}

Set<int> _collectReachableHitNodes(RetainerGraph graph, RetainerSolver solver) {
  final reach = solver.computeReachable();
  return {
    for (final node in graph.nodes)
      if (reach.isReachable(node.id) && node.totalBytes > node.unhitBytes)
        node.id,
  };
}

Set<int> _computeHotNodes(RetainerGraph graph, RetainerSolver solver) {
  final reach = solver.computeReachable();
  final dom = solver.computeDominators();
  final hot = <int>{};
  final queue = <int>[];
  for (final node in graph.nodes) {
    final id = node.id;
    if (!reach.isReachable(id)) continue;
    final directlyHit = node.totalBytes > node.unhitBytes;
    final dominatesHit =
        dom.dominatedTotalBytes[id] > dom.dominatedUnhitBytes[id];
    if (directlyHit || dominatesHit) {
      hot.add(id);
      queue.add(id);
    }
  }
  _propagateHotDispatchInputs(graph, reach, hot, queue);
  return hot;
}

void _propagateHotDispatchInputs(
  RetainerGraph graph,
  ReachabilityResult reach,
  Set<int> hot,
  List<int> queue,
) {
  var head = 0;
  while (head < queue.length) {
    final v = queue[head++];
    if (graph.nodes[v].isAndGate) {
      for (final edge in graph.incomingEdges(v)) {
        if (edge.kind == RetainerEdgeKind.dispatchTarget &&
            hot.add(edge.from)) {
          queue.add(edge.from);
        }
      }
      continue;
    }
    final solePred = _singleReachableDispatchPred(graph, reach, v);
    if (solePred != null && hot.add(solePred)) {
      queue.add(solePred);
    }
  }
}

int? _singleReachableDispatchPred(
  RetainerGraph graph,
  ReachabilityResult reach,
  int nodeId,
) {
  int? onlyPred;
  var count = 0;
  for (final edge in graph.incomingEdges(nodeId)) {
    if (!reach.isReachable(edge.from)) continue;
    count += 1;
    if (count > 1) return null;
    if (edge.kind != RetainerEdgeKind.dispatchTarget) return null;
    onlyPred = edge.from;
  }
  return onlyPred;
}

String _formatCompactWitness(
  RetainerGraph graph,
  RetentionWitness witness, {
  int maxEdges = 10,
}) {
  if (witness.edgeIds.isEmpty) {
    return graph.nodes[witness.targetNodeId].displayLabel;
  }
  final semanticEdges = [
    for (final id in witness.edgeIds)
      if (graph.edges[id].kind != RetainerEdgeKind.dispatchTarget)
        graph.edges[id],
  ];
  if (semanticEdges.isEmpty) return witness.format(graph);

  final skipped = semanticEdges.length > maxEdges
      ? semanticEdges.length - maxEdges
      : 0;
  final tail = skipped == 0 ? semanticEdges : semanticEdges.sublist(skipped);
  final parts = [
    for (final edge in tail) graph.describeEdge(edge, includePackage: true),
  ];
  final prefix = skipped == 0 ? '' : '... (+$skipped earlier edge(s)) ; ';
  return '$prefix${parts.join(' ; ')}';
}
