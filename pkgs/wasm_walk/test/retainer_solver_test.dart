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

import 'dart:math' as math;

import 'package:test/test.dart';
import 'package:wasm_walk/src/retainer_graph.dart';
import 'package:wasm_walk/src/retainer_solver.dart';

void main() {
  _registerGraphAndPolicyTests();
  _registerDominatorTests();
  _registerAndOrDispatchTests();
  _registerMultiRootTests();
  _registerCycleAndPolicyTests();
  _registerDifferentialTests();
  _registerPerformanceTests();
}

void _registerGraphAndPolicyTests() {
  group('RetainerGraph & CutPolicy', () {
    test('builder interns nodes, merges metadata, deduplicates edges, '
        'and infers cross-package', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
      final a = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:app/main.dart::main',
      );
      // Re-interning upgrades null metadata and zero weights.
      final aAgain = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:app/main.dart::main',
        libraryUri: 'package:app/main.dart',
        memberName: 'main',
        totalBytes: 200,
        unhitBytes: 50,
      );
      expect(aAgain, equals(a));

      final target = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:cupertino_ui/theme.dart::CupertinoTheme.of',
        libraryUri: 'package:cupertino_ui/theme.dart',
        className: 'CupertinoTheme',
        memberName: 'of',
        totalBytes: 500,
        unhitBytes: 500,
      );

      final eRoot = b.addEdge(
        from: root,
        to: a,
        kind: RetainerEdgeKind.entryPoint,
      );
      final e1 = b.addEdge(
        from: a,
        to: target,
        kind: RetainerEdgeKind.directCall,
      );
      final e1Dup = b.addEdge(
        from: a,
        to: target,
        kind: RetainerEdgeKind.directCall,
        sourceLocation: 'package:app/main.dart:12',
      );
      expect(e1Dup, equals(e1));

      final graph = b.build();
      expect(
        graph.edges[e1].sourceLocation,
        equals('package:app/main.dart:12'),
      );
      expect(graph.nodeCount, equals(3));
      expect(graph.edgeCount, equals(2));
      expect(graph.rootIds, equals([root]));
      expect(graph.totalBytes, equals(700));
      expect(graph.totalUnhitBytes, equals(550));
      expect(graph.edges[eRoot].isCrossPackage, isFalse);
      expect(graph.edges[e1].isCrossPackage, isTrue);
      expect(graph.nodes[target].packageName, equals('package:cupertino_ui'));
      expect(graph.nodes[target].displayLabel, equals('CupertinoTheme.of'));
      expect(graph.matchNodes('cupertino_ui'), equals({target}));

      final reweighted = graph.withNodeWeights({
        target: (totalBytes: 1200, unhitBytes: 900),
      }, resetMissing: true);
      expect(reweighted.nodes[a].totalBytes, equals(0));
      expect(reweighted.nodes[target].unhitBytes, equals(900));
      expect(reweighted.edgeCount, equals(graph.edgeCount));
    });

    test('CutPolicy presets and custom filters enforce expected rules', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::main');
      final app = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::run',
        libraryUri: 'package:app/main.dart',
        memberName: 'run',
      );
      final sinkA = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'sink::a',
        libraryUri: 'package:sink/a.dart',
        memberName: 'a',
      );
      final sinkB = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'sink::b',
        libraryUri: 'package:sink/b.dart',
        memberName: 'b',
      );
      final alloc = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::C',
        className: 'C',
      );
      final sel = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::foo',
        memberName: 'foo',
      );

      final eRoot = b.addEdge(
        from: root,
        to: app,
        kind: RetainerEdgeKind.directCall,
      );
      final eCross = b.addEdge(
        from: app,
        to: sinkA,
        kind: RetainerEdgeKind.directCall,
      );
      final eInternal = b.addEdge(
        from: sinkA,
        to: sinkB,
        kind: RetainerEdgeKind.directCall,
      );
      final eSamePkg = b.addEdge(
        from: app,
        to: alloc,
        kind: RetainerEdgeKind.allocation,
        isCrossPackage: false,
      );
      b.addDispatchAndGate(
        classAllocId: alloc,
        selectorId: sel,
        targetMemberId: sinkB,
      );

      final graph = b.build();
      final targets = {sinkA, sinkB};
      final dispatchEdge = graph.edges.firstWhere(
        (e) => e.kind == RetainerEdgeKind.dispatchTarget,
      );

      expect(
        CutPolicy.boundary.isCuttable(
          graph,
          graph.edges[eRoot],
          targetNodes: targets,
        ),
        isFalse,
      );
      expect(
        CutPolicy.boundary.isCuttable(
          graph,
          graph.edges[eInternal],
          targetNodes: targets,
        ),
        isFalse,
      );
      expect(
        CutPolicy.boundary.isCuttable(
          graph,
          dispatchEdge,
          targetNodes: targets,
        ),
        isFalse,
      );
      expect(
        CutPolicy.boundary.isCuttable(
          graph,
          graph.edges[eCross],
          targetNodes: targets,
        ),
        isTrue,
      );
      expect(
        CutPolicy.boundary.isCuttable(
          graph,
          graph.edges[eSamePkg],
          targetNodes: targets,
        ),
        isTrue,
      );

      expect(
        CutPolicy.crossPackage.isCuttable(
          graph,
          graph.edges[eSamePkg],
          targetNodes: targets,
        ),
        isFalse,
      );
      expect(
        CutPolicy.crossPackage.isCuttable(
          graph,
          graph.edges[eCross],
          targetNodes: targets,
        ),
        isTrue,
      );

      expect(
        CutPolicy.allCuttable.isCuttable(
          graph,
          graph.edges[eRoot],
          targetNodes: targets,
        ),
        isTrue,
      );
      expect(
        CutPolicy.allCuttable.isCuttable(
          graph,
          dispatchEdge,
          targetNodes: targets,
        ),
        isTrue,
      );

      expect(CutPolicy.fromName('boundary').name, equals('boundary'));
      expect(CutPolicy.fromName('cross-package').name, equals('cross-package'));
      expect(CutPolicy.fromName('all').name, equals('all'));
      expect(() => CutPolicy.fromName('bogus'), throwsFormatException);
    });

    test(
      'qualifiedLabel and describeEdge disambiguate dual-package symbols',
      () {
        final b = RetainerGraphBuilder();
        final matTheme = b.addNode(
          kind: RetainerNodeKind.member,
          key: 'package:material_ui/src/theme.dart::Theme.of',
          libraryUri: 'package:material_ui/src/theme.dart',
          className: 'Theme',
          memberName: 'of',
        );
        final fluTheme = b.addNode(
          kind: RetainerNodeKind.member,
          key: 'package:flutter/src/material/theme.dart::Theme.of',
          libraryUri: 'package:flutter/src/material/theme.dart',
          className: 'Theme',
          memberName: 'of',
        );
        final matCup = b.addNode(
          kind: RetainerNodeKind.member,
          key:
              'package:material_ui/src/theme_data.dart::'
              'CupertinoBasedMaterialThemeData.new',
          libraryUri: 'package:material_ui/src/theme_data.dart',
          className: 'CupertinoBasedMaterialThemeData',
          memberName: 'new',
        );
        final fluCup = b.addNode(
          kind: RetainerNodeKind.member,
          key:
              'package:flutter/src/material/theme_data.dart::'
              'CupertinoBasedMaterialThemeData.new',
          libraryUri: 'package:flutter/src/material/theme_data.dart',
          className: 'CupertinoBasedMaterialThemeData',
          memberName: 'new',
        );
        final coreObj = b.addNode(
          kind: RetainerNodeKind.member,
          key: 'dart:core::Object.toString',
          libraryUri: 'dart:core',
          className: 'Object',
          memberName: 'toString',
        );
        final appMain = b.addNode(
          kind: RetainerNodeKind.member,
          key: 'org-dartlang-app:///lib/main.dart::main',
          libraryUri: 'org-dartlang-app:///lib/main.dart',
          memberName: 'main',
        );
        final sel = b.addNode(
          kind: RetainerNodeKind.selector,
          key: 'sel::build',
          memberName: 'build',
        );
        final alloc = b.addNode(
          kind: RetainerNodeKind.classAlloc,
          key: 'alloc::package:material_ui/src/theme.dart::Theme',
          libraryUri: 'package:material_ui/src/theme.dart',
          className: 'Theme',
        );

        final eMat = b.addEdge(
          from: matTheme,
          to: matCup,
          kind: RetainerEdgeKind.directCall,
        );
        final eFlu = b.addEdge(
          from: fluTheme,
          to: fluCup,
          kind: RetainerEdgeKind.directCall,
        );

        final graph = b.build();
        expect(graph.nodes[matTheme].displayLabel, equals('Theme.of'));
        expect(
          graph.nodes[matTheme].qualifiedLabel,
          equals('material_ui:Theme.of'),
        );
        expect(
          graph.nodes[fluTheme].qualifiedLabel,
          equals('flutter:Theme.of'),
        );
        expect(
          graph.nodes[coreObj].qualifiedLabel,
          equals('dart:core:Object.toString'),
        );
        expect(graph.nodes[appMain].qualifiedLabel, equals('<app>:main'));
        expect(graph.nodes[sel].qualifiedLabel, equals('Selector(build)'));
        expect(
          graph.nodes[alloc].qualifiedLabel,
          equals('material_ui:Alloc(Theme)'),
        );

        expect(
          graph.describeEdge(graph.edges[eMat]),
          equals(
            'material_ui:Theme.of -[direct_call]-> '
            'material_ui:CupertinoBasedMaterialThemeData.new',
          ),
        );
        expect(
          graph.describeEdge(graph.edges[eFlu]),
          equals(
            'flutter:Theme.of -[direct_call]-> '
            'flutter:CupertinoBasedMaterialThemeData.new',
          ),
        );
        expect(
          graph.describeEdge(graph.edges[eMat], includePackage: false),
          equals(
            'Theme.of -[direct_call]-> CupertinoBasedMaterialThemeData.new',
          ),
        );

        // matchNodes can target package-qualified labels directly.
        expect(graph.matchNodes('material_ui:Theme.of'), equals({matTheme}));
        expect(graph.matchNodes('flutter:Theme.of'), equals({fluTheme}));
        expect(graph.nodes[matTheme].matchesLowercase('theme.of'), isTrue);
        expect(
          graph.nodes[matTheme].matchesLowercase('material_ui:theme.of'),
          isTrue,
        );
        expect(
          graph.nodes[matTheme].matchesLowercase('flutter:theme.of'),
          isFalse,
        );
      },
    );

    test('validates inputs, empty/zero-root/self-loop graphs, 64-bit weights, '
        'and unmodifiable typed-data views', () {
      // Empty graph (0 nodes, 0 edges).
      final emptyGraph = RetainerGraphBuilder().build();
      final emptySolver = RetainerSolver(emptyGraph);
      expect(emptySolver.computeReachable().reachableNodeCount, equals(0));
      expect(emptySolver.computeDominators().sccCount, equals(0));
      expect(emptySolver.rankSingleCuts(), isEmpty);
      expect(emptySolver.collectReachableHitNodes(), isEmpty);
      expect(emptySolver.computeHotNodes(), isEmpty);
      expect(emptySolver.simulateCut(const {}).freedNodeCount, equals(0));
      expect(
        emptySolver.findMinimalCutSets(const {}).alreadyUnreachable,
        isTrue,
      );

      // Zero-root graph with self-loop (all nodes unreachable).
      final zeroRootBuilder = RetainerGraphBuilder();
      final lone = zeroRootBuilder.addNode(
        kind: RetainerNodeKind.member,
        key: 'lone',
        totalBytes: 100,
        unhitBytes: 50,
      );
      zeroRootBuilder.addEdge(
        from: lone,
        to: lone,
        kind: RetainerEdgeKind.directCall,
      );
      final zeroRootSolver = RetainerSolver(zeroRootBuilder.build());
      expect(zeroRootSolver.computeReachable().reachableNodeCount, equals(0));
      expect(zeroRootSolver.computeDominators().sccCount, equals(0));
      expect(zeroRootSolver.collectReachableHitNodes(), isEmpty);
      expect(
        zeroRootSolver.findMinimalCutSets({lone}).alreadyUnreachable,
        isTrue,
      );

      // Validation errors: negative/inverted weights and atomic
      // addDispatchAndGate bounds check.
      final vb = RetainerGraphBuilder();
      expect(
        () => vb.addNode(
          kind: RetainerNodeKind.member,
          key: 'negTotal',
          totalBytes: -1,
        ),
        throwsRangeError,
      );
      expect(
        () => vb.addNode(
          kind: RetainerNodeKind.member,
          key: 'negUnhit',
          totalBytes: 10,
          unhitBytes: -1,
        ),
        throwsRangeError,
      );
      expect(
        () => vb.addNode(
          kind: RetainerNodeKind.member,
          key: 'inverted',
          totalBytes: 10,
          unhitBytes: 20,
        ),
        throwsArgumentError,
      );
      final r = vb.addNode(kind: RetainerNodeKind.root, key: 'root');
      final m = vb.addNode(
        kind: RetainerNodeKind.member,
        key: 'm',
        totalBytes: 1 << 31,
        unhitBytes: 1 << 31,
      );
      final beforeNodes = vb.nodeCount;
      final beforeEdges = vb.edgeCount;
      expect(
        () => vb.addDispatchAndGate(
          classAllocId: r,
          selectorId: 99,
          targetMemberId: m,
        ),
        throwsRangeError,
      );
      expect(vb.nodeCount, equals(beforeNodes));
      expect(vb.edgeCount, equals(beforeEdges));

      // Self-loop on reachable node + 64-bit byte total + unmodifiable views.
      vb.addEdge(from: r, to: m, kind: RetainerEdgeKind.directCall);
      vb.addEdge(from: m, to: m, kind: RetainerEdgeKind.directCall);
      final bigGraph = vb.build();
      expect(
        () => bigGraph.withNodeWeights({m: (totalBytes: 5, unhitBytes: 10)}),
        throwsArgumentError,
      );
      expect(
        () => bigGraph.withNodeWeights({99: (totalBytes: 5, unhitBytes: 5)}),
        throwsRangeError,
      );

      final bigSolver = RetainerSolver(bigGraph);
      final bigReach = bigSolver.computeReachable();
      final bigDom = bigSolver.computeDominators();
      expect(bigDom.nonTrivialSccCount, equals(1));
      expect(bigDom.dominatedTotalBytes[m], equals(1 << 31));
      expect(bigDom.dominatedUnhitBytes[m], equals(1 << 31));

      // Public typed-data views must reject mutation.
      expect(() => bigGraph.outOffsets[0] = 99, throwsUnsupportedError);
      expect(() => bigGraph.outEdgeIds[0] = 99, throwsUnsupportedError);
      expect(() => bigGraph.inOffsets[0] = 99, throwsUnsupportedError);
      expect(() => bigGraph.inEdgeIds[0] = 99, throwsUnsupportedError);
      expect(() => bigReach.reachableMask[0] = 0, throwsUnsupportedError);
      expect(() => bigDom.immediateDominator[0] = 99, throwsUnsupportedError);
      expect(() => bigDom.dominatedNodeCount[0] = 99, throwsUnsupportedError);
      expect(() => bigDom.dominatedTotalBytes[0] = 99, throwsUnsupportedError);
      expect(() => bigDom.dominatedUnhitBytes[0] = 99, throwsUnsupportedError);
      expect(() => bigDom.sccOfNode[0] = 99, throwsUnsupportedError);

      // findMinimalCutSets validates non-negative limits and returns cleanly
      // on zero limits.
      expect(
        () => bigSolver.findMinimalCutSets({m}, maxK: -1),
        throwsRangeError,
      );
      expect(
        () => bigSolver.findMinimalCutSets({m}, maxResults: -1),
        throwsRangeError,
      );
      expect(
        () => bigSolver.findMinimalCutSets({m}, maxSearchNodes: -1),
        throwsRangeError,
      );
      final zeroBudget = bigSolver.findMinimalCutSets(
        {m},
        policy: CutPolicy.allCuttable,
        maxSearchNodes: 0,
      );
      expect(zeroBudget.cutSets, isEmpty);
      expect(zeroBudget.truncated, isTrue);
      final zeroK = bigSolver.findMinimalCutSets(
        {m},
        policy: CutPolicy.allCuttable,
        maxK: 0,
      );
      expect(zeroK.cutSets, isEmpty);
      expect(zeroK.truncated, isFalse);
    });
  });
}

void _registerDominatorTests() {
  group('Dominators & k = 1 single-cut ranking', () {
    test('ranks branching k = 1 dominator cuts accurately', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final app = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::run',
        libraryUri: 'package:app/main.dart',
        memberName: 'run',
        totalBytes: 100,
        unhitBytes: 0,
      );
      final inkSparkle = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'flutter::InkSparkle',
        libraryUri: 'package:flutter/src/material/ink_sparkle.dart',
        className: 'InkSparkle',
        memberName: 'new',
        totalBytes: 1200,
        unhitBytes: 1200,
      );
      final sparkleShader = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'flutter::InkSparkle.shader',
        libraryUri: 'package:flutter/src/material/ink_sparkle.dart',
        className: 'InkSparkle',
        memberName: 'shader',
        totalBytes: 3800,
        unhitBytes: 3800,
      );
      final sharedHelper = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'flutter::SharedHelper',
        libraryUri: 'package:flutter/src/foundation/helper.dart',
        memberName: 'sharedHelper',
        totalBytes: 10000,
        unhitBytes: 10000,
      );
      final otherPath = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::other',
        libraryUri: 'package:app/other.dart',
        memberName: 'other',
        totalBytes: 300,
        unhitBytes: 300,
      );

      b.addEdge(from: root, to: app, kind: RetainerEdgeKind.entryPoint);
      final eInk = b.addEdge(
        from: app,
        to: inkSparkle,
        kind: RetainerEdgeKind.fieldInit,
      );
      final eShader = b.addEdge(
        from: inkSparkle,
        to: sparkleShader,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: inkSparkle,
        to: sharedHelper,
        kind: RetainerEdgeKind.directCall,
      );
      final eOther = b.addEdge(
        from: app,
        to: otherPath,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: otherPath,
        to: sharedHelper,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());
      final dom = solver.computeDominators();

      expect(dom.dominates(app, inkSparkle), isTrue);
      expect(dom.dominates(inkSparkle, sparkleShader), isTrue);
      expect(dom.dominates(inkSparkle, sharedHelper), isFalse);
      expect(dom.dominates(app, sharedHelper), isTrue);
      expect(dom.dominatedUnhitBytes[inkSparkle], equals(5000));
      expect(dom.dominatedUnhitBytes[otherPath], equals(300));

      final rawRanked = solver.rankSingleCuts(collapseChains: false);
      expect(
        rawRanked.map((r) => r.edgeId).toList(),
        equals([eInk, eShader, eOther]),
      );
      expect(rawRanked[0].freedUnhitBytes, equals(5000));
      expect(rawRanked[1].freedUnhitBytes, equals(3800));
      expect(rawRanked[2].freedUnhitBytes, equals(300));

      // Default collapseChains: true folds eShader (3800 > 2500) under eInk.
      final collapsed = solver.rankSingleCuts();
      expect(collapsed.map((r) => r.edgeId).toList(), equals([eInk, eOther]));
      expect(collapsed[0].collapsedChainCount, equals(2));
      expect(collapsed[0].chainSinkEdgeId, equals(eShader));
      expect(collapsed[0].chainSinkLabel, equals('flutter:InkSparkle.shader'));
      expect(collapsed[1].collapsedChainCount, equals(1));
      expect(collapsed[1].chainSinkEdgeId, isNull);

      // Every single-cut ranking must agree byte-for-byte with simulateCut.
      for (final item in [...rawRanked, ...collapsed]) {
        final cf = solver.simulateCut({item.edgeId});
        expect(item.freedNodeCount, equals(cf.freedNodeCount));
        expect(item.freedTotalBytes, equals(cf.freedTotalBytes));
        expect(item.freedUnhitBytes, equals(cf.freedUnhitBytes));
      }
    });

    test('collapses linear dominator chains across AND-gates while surfacing '
        'independent screens and ignoring <50% fan-out leaves', () {
      // Models devtools_app:
      // defaultScreens -> Alloc(NetworkScreen) -> [AND] -> NetworkScreen.build
      //   -> Alloc(ImageResponseView) -> [AND] -> ImageResponseView.build
      //   -> decodeImage -> findDecoderForData (~302 KB -> ~288 KB spine)
      //     -> Alloc(WebPDecoder) (53 KB fan-out leaf, <50%)
      // Independent siblings:
      // defaultScreens -> Alloc(MemoryScreen) (62 KB)
      // defaultScreens -> Alloc(PerfController) (57 KB)
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final screens = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/app.dart::defaultScreens',
        libraryUri: 'package:devtools_app/app.dart',
        memberName: 'defaultScreens',
        totalBytes: 1100,
        unhitBytes: 0,
      );
      final runApp = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/app.dart::runDevTools',
        libraryUri: 'package:devtools_app/app.dart',
        memberName: 'runDevTools',
      );
      final hotSel = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::build',
        memberName: 'build',
      );
      b.addEdge(from: root, to: runApp, kind: RetainerEdgeKind.entryPoint);
      final eRunScreens = b.addEdge(
        from: runApp,
        to: screens,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(from: root, to: hotSel, kind: RetainerEdgeKind.entryPoint);

      final allocNet = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::NetworkScreen',
        libraryUri: 'package:devtools_app/network.dart',
        className: 'NetworkScreen',
      );
      final netBuild = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/network.dart::NetworkScreen.build',
        libraryUri: 'package:devtools_app/network.dart',
        className: 'NetworkScreen',
        memberName: 'build',
        totalBytes: 5000,
        unhitBytes: 5000,
      );
      final allocImgView = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::ImageResponseView',
        libraryUri: 'package:devtools_app/image_view.dart',
        className: 'ImageResponseView',
      );
      final imgViewBuild = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/image_view.dart::ImageResponseView.build',
        libraryUri: 'package:devtools_app/image_view.dart',
        className: 'ImageResponseView',
        memberName: 'build',
        totalBytes: 4000,
        unhitBytes: 4000,
      );
      final decodeImg = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:image/image.dart::decodeImage',
        libraryUri: 'package:image/image.dart',
        memberName: 'decodeImage',
        totalBytes: 1000,
        unhitBytes: 1000,
      );
      final findDecoder = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:image/image.dart::findDecoderForData',
        libraryUri: 'package:image/image.dart',
        memberName: 'findDecoderForData',
        totalBytes: 235000,
        unhitBytes: 235000,
      );
      final webpDecoder = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:image/webp.dart::WebPDecoder.decode',
        libraryUri: 'package:image/webp.dart',
        className: 'WebPDecoder',
        memberName: 'decode',
        totalBytes: 53000,
        unhitBytes: 53000,
      );
      final memScreen = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/memory.dart::MemoryScreen.new',
        libraryUri: 'package:devtools_app/memory.dart',
        className: 'MemoryScreen',
        memberName: 'new',
        totalBytes: 62000,
        unhitBytes: 62000,
      );
      final perfCtrl = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/perf.dart::PerformanceController.new',
        libraryUri: 'package:devtools_app/perf.dart',
        className: 'PerformanceController',
        memberName: 'new',
        totalBytes: 57000,
        unhitBytes: 57000,
      );

      final eNet = b.addEdge(
        from: screens,
        to: allocNet,
        kind: RetainerEdgeKind.allocation,
      );
      b.addDispatchAndGate(
        classAllocId: allocNet,
        selectorId: hotSel,
        targetMemberId: netBuild,
      );
      final eImgView = b.addEdge(
        from: netBuild,
        to: allocImgView,
        kind: RetainerEdgeKind.allocation,
      );
      b.addDispatchAndGate(
        classAllocId: allocImgView,
        selectorId: hotSel,
        targetMemberId: imgViewBuild,
      );
      final eDecode = b.addEdge(
        from: imgViewBuild,
        to: decodeImg,
        kind: RetainerEdgeKind.directCall,
      );
      final eFind = b.addEdge(
        from: decodeImg,
        to: findDecoder,
        kind: RetainerEdgeKind.directCall,
      );
      final eWebp = b.addEdge(
        from: findDecoder,
        to: webpDecoder,
        kind: RetainerEdgeKind.directCall,
      );
      final eMem = b.addEdge(
        from: screens,
        to: memScreen,
        kind: RetainerEdgeKind.allocation,
      );
      final ePerf = b.addEdge(
        from: screens,
        to: perfCtrl,
        kind: RetainerEdgeKind.allocation,
      );

      final graph = b.build();
      final solver = RetainerSolver(graph);

      // Without zeroHitOnly, the hit-breaking runDevTools -> defaultScreens
      // edge dominates all three screens.
      final allCollapsed = solver.rankSingleCuts(limit: 5);
      expect(allCollapsed.first.edgeId, equals(eRunScreens));
      expect(
        allCollapsed.first.freedTotalBytes - allCollapsed.first.freedUnhitBytes,
        equals(1100),
      );

      // With zeroHitOnly: true, runDevTools -> defaultScreens (1100 B hit) is
      // excluded BEFORE chain collapsing, surfacing NetworkScreen (collapsed
      // 4-edge chain -> image:findDecoderForData), MemoryScreen, and
      // PerformanceController at #1, #2, and #3!
      final collapsed = solver.rankSingleCuts(limit: 5, zeroHitOnly: true);
      expect(
        collapsed.map((r) => r.edgeId).toList(),
        equals([eNet, eMem, ePerf]),
      );
      expect(collapsed[0].freedUnhitBytes, equals(298000));
      expect(collapsed[0].collapsedChainCount, equals(4));
      expect(collapsed[0].chainSinkEdgeId, equals(eFind));
      expect(collapsed[0].chainSinkLabel, equals('image:findDecoderForData'));
      final headJson = collapsed[0].toJson(graph);
      expect(headJson['collapsedChainCount'], equals(4));
      expect(headJson['chainSinkEdgeId'], equals(eFind));
      expect(headJson['chainSinkLabel'], equals('image:findDecoderForData'));

      // Uncollapsed zeroHitOnly ranking preserves every individual cold link.
      final raw = solver.rankSingleCuts(
        limit: 10,
        collapseChains: false,
        zeroHitOnly: true,
      );
      expect(
        raw.map((r) => r.edgeId).toList(),
        equals([eNet, eImgView, eDecode, eFind, eMem, ePerf, eWebp]),
      );
    });

    test('chain collapsing guards against parallel sibling AND-branches', () {
      // Root -> entry -> hub -> {Alloc(C), Selector(.foo)} -> gate -> C.foo ->
      // C.helper. Cutting entry -> hub frees all 6 nodes (10,010 B). Both
      // hub -> Alloc(C) and hub -> Selector(.foo) individually free 10,000 B
      // (> 50%), but they are parallel sibling AND-branches — only one extends
      // the spine, while C.foo -> C.helper (9,500 B, strictly nested in the
      // active spine) DOES extend it to chain length 3 under boundary policy
      // (not 4) and 5 under allCuttable (not 7).
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final entry = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:app/main.dart::main',
        libraryUri: 'package:app/main.dart',
        memberName: 'main',
      );
      final hub = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:app/hub.dart::hub',
        libraryUri: 'package:app/hub.dart',
        memberName: 'hub',
        totalBytes: 10,
        unhitBytes: 10,
      );
      final allocC = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::C',
        libraryUri: 'package:lib/c.dart',
        className: 'C',
      );
      final selFoo = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::foo',
        memberName: 'foo',
      );
      final cFoo = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:lib/c.dart::C.foo',
        libraryUri: 'package:lib/c.dart',
        className: 'C',
        memberName: 'foo',
        totalBytes: 500,
        unhitBytes: 500,
      );
      final cHelper = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:lib/c.dart::C.helper',
        libraryUri: 'package:lib/c.dart',
        className: 'C',
        memberName: 'helper',
        totalBytes: 9500,
        unhitBytes: 9500,
      );

      b.addEdge(from: root, to: entry, kind: RetainerEdgeKind.entryPoint);
      final eHub = b.addEdge(
        from: entry,
        to: hub,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(from: hub, to: allocC, kind: RetainerEdgeKind.allocation);
      b.addEdge(from: hub, to: selFoo, kind: RetainerEdgeKind.selectorCall);
      b.addDispatchAndGate(
        classAllocId: allocC,
        selectorId: selFoo,
        targetMemberId: cFoo,
      );
      final eHelper = b.addEdge(
        from: cFoo,
        to: cHelper,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());
      // Under default boundary policy (excluding dispatchTarget plumbing):
      // chain is 3 (eHub -> one AND branch -> eHelper), NOT 4.
      final collapsed = solver.rankSingleCuts();
      expect(collapsed, hasLength(1));
      expect(collapsed.single.edgeId, equals(eHub));
      expect(collapsed.single.freedUnhitBytes, equals(10010));
      expect(collapsed.single.collapsedChainCount, equals(3));
      expect(collapsed.single.chainSinkEdgeId, equals(eHelper));
      expect(collapsed.single.chainSinkLabel, equals('lib:C.helper'));

      // Under allCuttable (including entryPoint + dispatchTarget plumbing):
      // root->entry -> eHub -> Alloc -> gate -> C.foo -> C.helper = 6
      // (blocking both parallel sibling Selector edges, so NOT 8).
      final allCollapsed = solver.rankSingleCuts(policy: CutPolicy.allCuttable);
      expect(allCollapsed, hasLength(1));
      expect(allCollapsed.single.collapsedChainCount, equals(6));
      expect(allCollapsed.single.chainSinkEdgeId, equals(eHelper));
    });

    test('collectReachableHitNodes and computeHotNodes preserve AND-gate '
        'inputs without poisoning cold sibling alloc_cone branches', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final main = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::main',
        totalBytes: 100,
        unhitBytes: 0,
      );
      final allocHot = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::HotSub',
        className: 'HotSub',
      );
      final allocCold = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::ColdSub',
        className: 'ColdSub',
      );
      // Shared multi-input OR-node (like alloc_cone::Base.describe).
      final allocCone = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc_cone::Base.describe',
      );
      final selDescribe = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::describe',
        memberName: 'describe',
      );
      final baseDescribe = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'Base.describe',
        totalBytes: 300,
        unhitBytes: 0,
      );
      final selHotOnly = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::hotOnly',
        memberName: 'hotOnly',
      );
      final hotMethod = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'HotSub.hotOnly',
        totalBytes: 200,
        unhitBytes: 0,
      );
      final deadHit = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'dead::hit',
        totalBytes: 50,
        unhitBytes: 0,
      );

      b.addEdge(from: root, to: main, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: allocHot, kind: RetainerEdgeKind.allocation);
      b.addEdge(from: main, to: allocCold, kind: RetainerEdgeKind.allocation);
      b.addEdge(
        from: main,
        to: selDescribe,
        kind: RetainerEdgeKind.selectorCall,
      );
      b.addEdge(
        from: main,
        to: selHotOnly,
        kind: RetainerEdgeKind.selectorCall,
      );
      b.addEdge(
        from: allocHot,
        to: allocCone,
        kind: RetainerEdgeKind.dispatchTarget,
      );
      b.addEdge(
        from: allocCold,
        to: allocCone,
        kind: RetainerEdgeKind.dispatchTarget,
      );
      final coneGate = b.addDispatchAndGate(
        classAllocId: allocCone,
        selectorId: selDescribe,
        targetMemberId: baseDescribe,
      );
      final hotGate = b.addDispatchAndGate(
        classAllocId: allocHot,
        selectorId: selHotOnly,
        targetMemberId: hotMethod,
      );

      final solver = RetainerSolver(b.build());
      expect(
        solver.collectReachableHitNodes(),
        unorderedEquals([main, baseDescribe, hotMethod]),
      );
      expect(solver.collectReachableHitNodes(), isNot(contains(deadHit)));

      final hotNodes = solver.computeHotNodes();
      expect(
        hotNodes,
        containsAll([
          root,
          main,
          baseDescribe,
          coneGate,
          allocCone,
          selDescribe,
          hotMethod,
          hotGate,
          allocHot,
          selHotOnly,
        ]),
      );
      // Multi-input alloc_cone OR-node must NOT poison cold sibling Alloc!
      expect(hotNodes, isNot(contains(allocCold)));
    });

    test('handles cyclic AND-gate rescue trap identically to simulateCut', () {
      // Counterexample graph:
      // Root -> v -> y -> gate(AND of a & y) -> y, and Root -> a -> gate.
      // Cutting Root -> v must kill {v, y, gate}, NOT just {v}.
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final v = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'v',
        totalBytes: 100,
        unhitBytes: 100,
      );
      final a = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'a',
        totalBytes: 200,
        unhitBytes: 200,
      );
      final y = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'y',
        totalBytes: 400,
        unhitBytes: 400,
      );
      final gate = b.addNode(kind: RetainerNodeKind.andGate, key: 'gate');

      final eRootV = b.addEdge(
        from: root,
        to: v,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(from: v, to: y, kind: RetainerEdgeKind.directCall);
      b.addEdge(from: root, to: a, kind: RetainerEdgeKind.directCall);
      b.addEdge(from: a, to: gate, kind: RetainerEdgeKind.dispatchTarget);
      b.addEdge(from: y, to: gate, kind: RetainerEdgeKind.dispatchTarget);
      b.addEdge(from: gate, to: y, kind: RetainerEdgeKind.dispatchTarget);

      final solver = RetainerSolver(b.build());
      final cf = solver.simulateCut({eRootV});
      expect(cf.freedNodeIds, unorderedEquals([v, y, gate]));
      expect(cf.freedUnhitBytes, equals(500));

      final ranked = solver.rankSingleCuts(policy: CutPolicy.allCuttable);
      final impactV = ranked.firstWhere((r) => r.edgeId == eRootV);
      expect(impactV.freedNodeCount, equals(3));
      expect(impactV.freedUnhitBytes, equals(500));
    });
  });
}

void _registerAndOrDispatchTests() {
  group('AND-OR virtual dispatch', () {
    test('cutting EITHER Alloc(C) OR Selector(.foo) disconnects C.foo', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final entry = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::main',
        libraryUri: 'package:app/main.dart',
        memberName: 'main',
      );
      final allocC = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::C',
        libraryUri: 'package:lib/c.dart',
        className: 'C',
      );
      final selFoo = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::foo',
        memberName: 'foo',
      );
      final cFoo = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:lib/c.dart::C.foo',
        libraryUri: 'package:lib/c.dart',
        className: 'C',
        memberName: 'foo',
        totalBytes: 4200,
        unhitBytes: 4200,
      );

      b.addEdge(from: root, to: entry, kind: RetainerEdgeKind.entryPoint);
      final eAlloc = b.addEdge(
        from: entry,
        to: allocC,
        kind: RetainerEdgeKind.allocation,
      );
      final eSel = b.addEdge(
        from: entry,
        to: selFoo,
        kind: RetainerEdgeKind.selectorCall,
      );
      final gate = b.addDispatchAndGate(
        classAllocId: allocC,
        selectorId: selFoo,
        targetMemberId: cFoo,
      );

      final solver = RetainerSolver(b.build());
      expect(solver.computeReachable().isReachable(cFoo), isTrue);

      // Cutting ONLY allocation disconnects gate and C.foo.
      final cfAlloc = solver.simulateCut({eAlloc});
      expect(cfAlloc.freedNodeIds, unorderedEquals([allocC, gate, cFoo]));
      expect(cfAlloc.freedUnhitBytes, equals(4200));

      // Cutting ONLY selector also disconnects gate and C.foo.
      final cfSel = solver.simulateCut({eSel});
      expect(cfSel.freedNodeIds, unorderedEquals([selFoo, gate, cFoo]));
      expect(cfSel.freedUnhitBytes, equals(4200));

      // rankSingleCuts finds both 1-edge cuts with exact bytes.
      final ranked = solver.rankSingleCuts();
      expect(ranked.map((r) => r.edgeId), unorderedEquals([eAlloc, eSel]));
      for (final item in ranked) {
        expect(item.freedUnhitBytes, equals(4200));
      }

      // findMinimalCutSets finds BOTH 1-edge cuts and ignores dispatchTarget.
      final search = solver.findMinimalCutSets({cFoo});
      expect(search.uncuttable, isFalse);
      expect(search.cutSets, hasLength(2));
      expect(
        search.cutSets.map((c) => c.cutEdgeIds).toList(),
        unorderedEquals([
          [eAlloc],
          [eSel],
        ]),
      );

      // explainTargets captures the AND-gate and both input branches.
      final witnesses = solver.explainTargets({cFoo});
      expect(witnesses, isNotEmpty);
      expect(witnesses.first.andGateNodeIds, contains(gate));
      expect(witnesses.first.edgeIds, containsAll([eAlloc, eSel]));
    });

    test('multi-allocator AND-OR finds 1-cut selector AND 2-cut allocs '
        'without non-minimal supersets', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final main = b.addNode(kind: RetainerNodeKind.member, key: 'main');
      final a1 = b.addNode(kind: RetainerNodeKind.member, key: 'A1');
      final a2 = b.addNode(kind: RetainerNodeKind.member, key: 'A2');
      final s1 = b.addNode(kind: RetainerNodeKind.member, key: 'S1');
      final allocC = b.addNode(
        kind: RetainerNodeKind.classAlloc,
        key: 'alloc::C',
        className: 'C',
      );
      final selFoo = b.addNode(
        kind: RetainerNodeKind.selector,
        key: 'sel::foo',
        memberName: 'foo',
      );
      final cFoo = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'C.foo',
        totalBytes: 2500,
        unhitBytes: 2500,
      );

      b.addEdge(from: root, to: main, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: a1, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: a2, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: s1, kind: RetainerEdgeKind.entryPoint);

      final eAlloc1 = b.addEdge(
        from: a1,
        to: allocC,
        kind: RetainerEdgeKind.allocation,
      );
      final eAlloc2 = b.addEdge(
        from: a2,
        to: allocC,
        kind: RetainerEdgeKind.allocation,
      );
      final eSel = b.addEdge(
        from: s1,
        to: selFoo,
        kind: RetainerEdgeKind.selectorCall,
      );
      b.addDispatchAndGate(
        classAllocId: allocC,
        selectorId: selFoo,
        targetMemberId: cFoo,
      );

      final solver = RetainerSolver(b.build());

      // Default extraDepth: 0 stops at k_min = 1 (finds only [eSel]).
      final minOnly = solver.findMinimalCutSets({cFoo}, maxK: 3);
      expect(minOnly.cutSets.map((c) => c.cutEdgeIds).toList(), [
        [eSel],
      ]);

      // With extraDepth: 1, also discovers the k = 2 allocator cut without
      // emitting non-minimal supersets like [eSel, eAlloc1].
      final result = solver.findMinimalCutSets({cFoo}, maxK: 3, extraDepth: 1);
      expect(result.cutSets.map((c) => c.cutEdgeIds).toList(), [
        [eSel],
        [eAlloc1, eAlloc2]..sort(),
      ]);
      expect(result.cutSets, hasLength(2));
    });

    test('extraDepth and maxSearchTime bound iterative deepening cleanly', () {
      // Target has a k = 2 cut ({eA, eHub}) AND a k = 3 cut ({eA, eM1, eM2}).
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final a = b.addNode(kind: RetainerNodeKind.member, key: 'a');
      final hub = b.addNode(kind: RetainerNodeKind.member, key: 'hub');
      final m1 = b.addNode(kind: RetainerNodeKind.member, key: 'm1');
      final m2 = b.addNode(kind: RetainerNodeKind.member, key: 'm2');
      final target = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'target',
        totalBytes: 1000,
        unhitBytes: 1000,
      );
      b.addEdge(from: root, to: a, kind: RetainerEdgeKind.entryPoint);
      final eA = b.addEdge(
        from: a,
        to: target,
        kind: RetainerEdgeKind.directCall,
      );
      final eHub = b.addEdge(
        from: a,
        to: hub,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(from: hub, to: m1, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: hub, to: m2, kind: RetainerEdgeKind.entryPoint);
      final eM1 = b.addEdge(
        from: m1,
        to: target,
        kind: RetainerEdgeKind.directCall,
      );
      final eM2 = b.addEdge(
        from: m2,
        to: target,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());

      // extraDepth: 0 finds k_min = 2 ({eA, eHub}) and stops without k = 3.
      final depth0 = solver.findMinimalCutSets({target}, maxK: 5);
      expect(depth0.truncated, isFalse);
      expect(depth0.cutSets.map((c) => c.cutEdgeIds).toList(), [
        [eA, eHub]..sort(),
      ]);

      // extraDepth: 1 explores k = 3 too, finding {eA, eM1, eM2}.
      final depth1 = solver.findMinimalCutSets(
        {target},
        maxK: 5,
        extraDepth: 1,
      );
      expect(depth1.truncated, isFalse);
      expect(depth1.cutSets.map((c) => c.cutEdgeIds).toList(), [
        [eA, eHub]..sort(),
        [eA, eM1, eM2]..sort(),
      ]);

      // maxSearchTime: Duration.zero truncates cleanly without hanging.
      final timedOut = solver.findMinimalCutSets(
        {target},
        maxK: 5,
        maxSearchTime: Duration.zero,
      );
      expect(timedOut.truncated, isTrue);

      // Negative extraDepth or maxSearchTime fails loudly.
      expect(
        () => solver.findMinimalCutSets({target}, extraDepth: -1),
        throwsRangeError,
      );
      expect(
        () => solver.findMinimalCutSets({
          target,
        }, maxSearchTime: const Duration(milliseconds: -1)),
        throwsArgumentError,
      );
    });

    test('zero-indegree AND-gate is never reachable', () {
      final b = RetainerGraphBuilder();
      b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final orphanGate = b.addNode(
        kind: RetainerNodeKind.andGate,
        key: 'orphanGate',
      );
      final leaf = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'leaf',
        totalBytes: 500,
        unhitBytes: 500,
      );
      b.addEdge(
        from: orphanGate,
        to: leaf,
        kind: RetainerEdgeKind.dispatchTarget,
      );

      final solver = RetainerSolver(b.build());
      final reach = solver.computeReachable();
      expect(reach.isReachable(orphanGate), isFalse);
      expect(reach.isReachable(leaf), isFalse);
    });
  });
}

void _registerMultiRootTests() {
  group('Multi-root Flutter cluster scenarios', () {
    test('devtools_app 2-root cluster: Theme.build + TextField -> '
        'ColorScheme.fromSeed', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
      final main = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:devtools_app/main.dart::main',
        libraryUri: 'package:devtools_app/main.dart',
        memberName: 'main',
      );
      final themeBuild = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:flutter/src/material/theme.dart::Theme.build',
        libraryUri: 'package:flutter/src/material/theme.dart',
        className: 'Theme',
        memberName: 'build',
      );
      final textField = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:flutter/src/material/text_field.dart::TextField.build',
        libraryUri: 'package:flutter/src/material/text_field.dart',
        className: 'TextField',
        memberName: 'build',
      );
      final fromSeed = b.addNode(
        kind: RetainerNodeKind.member,
        key:
            'package:flutter/src/material/color_scheme.dart::'
            'ColorScheme.fromSeed',
        libraryUri: 'package:flutter/src/material/color_scheme.dart',
        className: 'ColorScheme',
        memberName: 'fromSeed',
        totalBytes: 2100,
        unhitBytes: 2100,
      );
      final mcuCore = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'package:material_color_utilities/hct.dart::Hct.fromInt',
        libraryUri: 'package:material_color_utilities/hct.dart',
        className: 'Hct',
        memberName: 'fromInt',
        totalBytes: 15000,
        unhitBytes: 15000,
      );

      // App entrypoint spine marked uncuttable (entryPoint).
      b.addEdge(from: root, to: main, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: themeBuild, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: main, to: textField, kind: RetainerEdgeKind.entryPoint);

      final eTheme = b.addEdge(
        from: themeBuild,
        to: fromSeed,
        kind: RetainerEdgeKind.directCall,
        sourceLocation: 'theme.dart:118',
      );
      final eText = b.addEdge(
        from: textField,
        to: fromSeed,
        kind: RetainerEdgeKind.directCall,
        sourceLocation: 'text_field.dart:942',
      );
      b.addEdge(from: fromSeed, to: mcuCore, kind: RetainerEdgeKind.directCall);

      final solver = RetainerSolver(b.build());

      // No 1-edge cut exists for ColorScheme.fromSeed.
      final k1 = solver.findMinimalCutSets({fromSeed}, maxK: 1);
      expect(k1.cutSets, isEmpty);
      expect(k1.uncuttable, isFalse);

      // k = 2 finds exact 2-root cut freeing 17,100 cold bytes including MCU!
      final k2 = solver.findMinimalCutSets({fromSeed}, maxK: 3);
      expect(k2.cutSets, hasLength(1));
      expect(k2.cutSets.single.cutEdgeIds, unorderedEquals([eTheme, eText]));
      expect(k2.cutSets.single.freedUnhitBytes, equals(17100));
      expect(k2.cutSets.single.bytesPerCut, equals(8550.0));
      expect(
        k2.cutSets.single.packageBreakdown.first.packageName,
        equals('package:material_color_utilities'),
      );

      // explainTargets returns both retention roots.
      final witnesses = solver.explainTargets({fromSeed}, maxWitnesses: 5);
      expect(witnesses, hasLength(2));
      final witnessEdges = witnesses.expand((w) => w.edgeIds).toSet();
      expect(witnessEdges, containsAll([eTheme, eText]));
    });

    test('cupertino_ui 3-root cluster: Checkbox.adaptive + '
        'PageTransitionsTheme + Theme.build', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
      final app = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::runApp',
        libraryUri: 'package:app/main.dart',
        memberName: 'runApp',
      );
      final checkbox = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::Checkbox.adaptive',
        libraryUri: 'package:material_ui/checkbox.dart',
        className: 'Checkbox',
        memberName: 'adaptive',
      );
      final transitions = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::PageTransitionsTheme._defaultBuilders',
        libraryUri: 'package:material_ui/page_transitions.dart',
        className: 'PageTransitionsTheme',
        memberName: '_defaultBuilders',
      );
      final theme = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::Theme.build',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'Theme',
        memberName: 'build',
      );

      final cupCheckbox = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::CupertinoCheckbox',
        libraryUri: 'package:cupertino_ui/checkbox.dart',
        className: 'CupertinoCheckbox',
        memberName: 'new',
        totalBytes: 4100,
        unhitBytes: 4100,
      );
      final cupRoute = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::CupertinoPageTransition',
        libraryUri: 'package:cupertino_ui/route.dart',
        className: 'CupertinoPageTransition',
        memberName: 'new',
        totalBytes: 5000,
        unhitBytes: 5000,
      );
      final cupTheme = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::CupertinoThemeData',
        libraryUri: 'package:cupertino_ui/theme.dart',
        className: 'CupertinoThemeData',
        memberName: 'resolveFrom',
        totalBytes: 5000,
        unhitBytes: 5000,
      );

      b.addEdge(from: root, to: app, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: app, to: checkbox, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: app, to: transitions, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: app, to: theme, kind: RetainerEdgeKind.entryPoint);

      final e1 = b.addEdge(
        from: checkbox,
        to: cupCheckbox,
        kind: RetainerEdgeKind.platformBranch,
      );
      final e2 = b.addEdge(
        from: transitions,
        to: cupRoute,
        kind: RetainerEdgeKind.constRef,
      );
      final e3 = b.addEdge(
        from: theme,
        to: cupTheme,
        kind: RetainerEdgeKind.directCall,
      );
      // Internal cupertino cross-calls should be ignored by CutPolicy.boundary.
      b.addEdge(
        from: cupCheckbox,
        to: cupTheme,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: cupRoute,
        to: cupTheme,
        kind: RetainerEdgeKind.directCall,
      );

      final graph = b.build();
      final solver = RetainerSolver(graph);
      final cupNodes = graph.matchNodes('package:cupertino_ui');
      expect(cupNodes, unorderedEquals([cupCheckbox, cupRoute, cupTheme]));

      expect(solver.findMinimalCutSets(cupNodes, maxK: 2).cutSets, isEmpty);

      final k3 = solver.findMinimalCutSets(
        cupNodes,
        policy: CutPolicy.crossPackage,
        maxK: 4,
      );
      expect(k3.cutSets, hasLength(1));
      expect(k3.cutSets.single.cutEdgeIds, unorderedEquals([e1, e2, e3]));
      expect(k3.cutSets.single.freedUnhitBytes, equals(14100));

      final witnesses = solver.explainTargets(cupNodes, maxWitnesses: 5);
      expect(witnesses, hasLength(3));
    });

    test('explainTargets finds all roots through a shared suffix bridge', () {
      // Theme.build -> CupertinoThemeData -> ColorScheme.fromSeed
      // TextField   -> CupertinoThemeData -> ColorScheme.fromSeed
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
      final themeBuild = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::Theme.build',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'Theme',
        memberName: 'build',
      );
      final textField = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::TextField.build',
        libraryUri: 'package:material_ui/text_field.dart',
        className: 'TextField',
        memberName: 'build',
      );
      final sharedSuffix = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::CupertinoThemeData.resolveFrom',
        libraryUri: 'package:cupertino_ui/theme.dart',
        className: 'CupertinoThemeData',
        memberName: 'resolveFrom',
      );
      final fromSeed = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::ColorScheme.fromSeed',
        libraryUri: 'package:material_ui/color_scheme.dart',
        className: 'ColorScheme',
        memberName: 'fromSeed',
        totalBytes: 17100,
        unhitBytes: 17100,
      );

      b.addEdge(from: root, to: themeBuild, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: root, to: textField, kind: RetainerEdgeKind.entryPoint);
      final eTheme = b.addEdge(
        from: themeBuild,
        to: sharedSuffix,
        kind: RetainerEdgeKind.directCall,
      );
      final eText = b.addEdge(
        from: textField,
        to: sharedSuffix,
        kind: RetainerEdgeKind.directCall,
      );
      final eSuffix = b.addEdge(
        from: sharedSuffix,
        to: fromSeed,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());
      final witnesses = solver.explainTargets({fromSeed}, maxWitnesses: 5);
      expect(witnesses, hasLength(2));
      final allEdges = witnesses.expand((w) => w.edgeIds).toSet();
      expect(allEdges, containsAll([eTheme, eText, eSuffix]));
      expect(
        witnesses.map((w) => w.edgeIds).toList(),
        unorderedEquals([
          containsAllInOrder([eTheme, eSuffix]),
          containsAllInOrder([eText, eSuffix]),
        ]),
      );
    });
  });
}

void _registerCycleAndPolicyTests() {
  group('Cyclic SCCs & policy filtering', () {
    test('terminates cleanly on cyclic Theme SCC and finds exact cuts', () {
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root');
      final app = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'app::build',
        libraryUri: 'package:app/main.dart',
        memberName: 'build',
      );
      final themeBuild = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::Theme.build',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'Theme',
        memberName: 'build',
        totalBytes: 1000,
        unhitBytes: 0,
      );
      final themeOf = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'material::Theme.of',
        libraryUri: 'package:material_ui/theme.dart',
        className: 'Theme',
        memberName: 'of',
        totalBytes: 800,
        unhitBytes: 0,
      );
      final inheritedCup = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::InheritedCupertinoTheme',
        libraryUri: 'package:cupertino_ui/theme.dart',
        className: 'InheritedCupertinoTheme',
        memberName: 'build',
        totalBytes: 6000,
        unhitBytes: 6000,
      );
      final cupLeaf = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'cupertino::CupertinoColors',
        libraryUri: 'package:cupertino_ui/colors.dart',
        className: 'CupertinoColors',
        memberName: 'systemBlue',
        totalBytes: 2500,
        unhitBytes: 2500,
      );

      b.addEdge(from: root, to: app, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: app, to: themeBuild, kind: RetainerEdgeKind.entryPoint);
      // Cycle: Theme.build <-> Theme.of <-> InheritedCupertinoTheme ->
      // Theme.build.
      b.addEdge(
        from: themeBuild,
        to: themeOf,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: themeOf,
        to: themeBuild,
        kind: RetainerEdgeKind.directCall,
      );
      final eBuildCup = b.addEdge(
        from: themeBuild,
        to: inheritedCup,
        kind: RetainerEdgeKind.directCall,
      );
      final eOfCup = b.addEdge(
        from: themeOf,
        to: inheritedCup,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: inheritedCup,
        to: themeBuild,
        kind: RetainerEdgeKind.directCall,
      );
      // Target-internal cycle: InheritedCupertinoTheme <-> CupertinoColors
      b.addEdge(
        from: inheritedCup,
        to: cupLeaf,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(
        from: cupLeaf,
        to: inheritedCup,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());
      final dom = solver.computeDominators();
      expect(dom.nonTrivialSccCount, equals(1));
      expect(dom.sccOfNode[themeBuild], equals(dom.sccOfNode[inheritedCup]));

      final targets = {inheritedCup, cupLeaf};
      final result = solver.findMinimalCutSets(
        targets,
        policy: CutPolicy.crossPackage,
        maxK: 3,
      );
      expect(result.cutSets, hasLength(1));
      expect(
        result.cutSets.single.cutEdgeIds,
        unorderedEquals([eBuildCup, eOfCup]),
      );
      expect(result.cutSets.single.freedUnhitBytes, equals(8500));

      final cf = solver.simulateCut(result.cutSets.single.cutEdgeIds.toSet());
      expect(cf.freedNodeIds, unorderedEquals([inheritedCup, cupLeaf]));
    });

    test('ignores uncuttable main -> runApp and sink-internal edges', () {
      final b = RetainerGraphBuilder();
      final main = b.addNode(
        kind: RetainerNodeKind.root,
        key: 'root::main',
        libraryUri: 'package:app/main.dart',
        memberName: 'main',
      );
      final runApp = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'flutter::runApp',
        libraryUri: 'package:flutter/widgets.dart',
        memberName: 'runApp',
      );
      final sinkEntry = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'sink::entry',
        libraryUri: 'package:sink/entry.dart',
        memberName: 'entry',
        totalBytes: 1000,
        unhitBytes: 1000,
      );
      final sinkDeep = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'sink::deep',
        libraryUri: 'package:sink/deep.dart',
        memberName: 'deep',
        totalBytes: 9000,
        unhitBytes: 9000,
      );

      final eMainRunApp = b.addEdge(
        from: main,
        to: runApp,
        kind: RetainerEdgeKind.directCall,
      );
      final eBridge = b.addEdge(
        from: runApp,
        to: sinkEntry,
        kind: RetainerEdgeKind.directCall,
      );
      final eSinkInternal = b.addEdge(
        from: sinkEntry,
        to: sinkDeep,
        kind: RetainerEdgeKind.directCall,
      );

      final solver = RetainerSolver(b.build());
      final result = solver.findMinimalCutSets({sinkEntry, sinkDeep});
      expect(result.cutSets, hasLength(1));
      expect(result.cutSets.single.cutEdgeIds, equals([eBridge]));
      expect(result.cutSets.single.cutEdgeIds, isNot(contains(eMainRunApp)));
      expect(result.cutSets.single.cutEdgeIds, isNot(contains(eSinkInternal)));

      // Excluding eBridge leaves only uncuttable main -> runApp.
      final blocked = solver.findMinimalCutSets({
        sinkEntry,
        sinkDeep,
      }, policy: CutPolicy.boundary.copyWith(excludedEdgeIds: {eBridge}));
      expect(blocked.uncuttable, isTrue);
      expect(blocked.cutSets, isEmpty);
    });

    test('preservedNodes marks overlapping or hot-only targets uncuttable '
        'and skips shallower preserved-breaking cuts without starving deeper '
        'valid cuts', () {
      // Models CupertinoPageTransitionsBuilder + Element.rebuild on
      // slide_puzzle:
      // - 2 callers (c1, c2) reach hotHub (preserved), which reaches target
      //   via 3 cold branches (w1, w2, w3 -> target).
      // - Cutting {c1->hotHub, c2->hotHub} is k=2 but breaks hotHub.
      // - Cutting {w1->target, w2->target, w3->target} is k=3 and preserves
      //   hotHub!
      final b = RetainerGraphBuilder();
      final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
      final c1 = b.addNode(kind: RetainerNodeKind.member, key: 'caller1');
      final c2 = b.addNode(kind: RetainerNodeKind.member, key: 'caller2');
      final hotHub = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'Element.rebuild',
        totalBytes: 5000,
        unhitBytes: 0,
      );
      final w1 = b.addNode(kind: RetainerNodeKind.member, key: 'cold1');
      final w2 = b.addNode(kind: RetainerNodeKind.member, key: 'cold2');
      final w3 = b.addNode(kind: RetainerNodeKind.member, key: 'cold3');
      final target = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'CupertinoPageTransitionsBuilder',
        totalBytes: 1800,
        unhitBytes: 1800,
      );

      b.addEdge(from: root, to: c1, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: root, to: c2, kind: RetainerEdgeKind.entryPoint);
      final eC1Hot = b.addEdge(
        from: c1,
        to: hotHub,
        kind: RetainerEdgeKind.directCall,
      );
      final eC2Hot = b.addEdge(
        from: c2,
        to: hotHub,
        kind: RetainerEdgeKind.directCall,
      );
      b.addEdge(from: hotHub, to: w1, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: hotHub, to: w2, kind: RetainerEdgeKind.entryPoint);
      b.addEdge(from: hotHub, to: w3, kind: RetainerEdgeKind.entryPoint);
      final eW1 = b.addEdge(
        from: w1,
        to: target,
        kind: RetainerEdgeKind.allocation,
      );
      final eW2 = b.addEdge(
        from: w2,
        to: target,
        kind: RetainerEdgeKind.allocation,
      );
      final eW3 = b.addEdge(
        from: w3,
        to: target,
        kind: RetainerEdgeKind.allocation,
      );

      final solver = RetainerSolver(b.build());

      // Without preservedNodes, k=2 cut {c1->hotHub, c2->hotHub} wins.
      final unrestricted = solver.findMinimalCutSets({target}, maxK: 3);
      expect(
        unrestricted.cutSets.first.cutEdgeIds,
        unorderedEquals([eC1Hot, eC2Hot]),
      );

      // (a) Target overlapping preservedNodes is immediately uncuttable.
      final overlapping = solver.findMinimalCutSets(
        {target, hotHub},
        preservedNodes: {hotHub},
        maxK: 4,
      );
      expect(overlapping.uncuttable, isTrue);
      expect(overlapping.cutSets, isEmpty);

      // (b) Preserving hotHub skips k=2 {c1->hotHub, c2->hotHub} without
      // starving maxResults=1, finding the k=3 cold cut {eW1, eW2, eW3}!
      final preserved = solver.findMinimalCutSets(
        {target},
        preservedNodes: {hotHub},
        maxK: 4,
        maxResults: 1,
      );
      expect(preserved.uncuttable, isFalse);
      expect(preserved.cutSets, hasLength(1));
      expect(
        preserved.cutSets.single.cutEdgeIds,
        unorderedEquals([eW1, eW2, eW3]),
      );
      expect(preserved.cutSets.single.freedUnhitBytes, equals(1800));
      expect(preserved.cutSets.single.freedTotalBytes, equals(1800));

      // (c) Single-edge preserved bridge into target is detected as uncuttable.
      final singleHot = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'hotOnlyBridge',
      );
      final trappedTarget = b.addNode(
        kind: RetainerNodeKind.member,
        key: 'trappedCold',
      );
      b.addEdge(from: c1, to: singleHot, kind: RetainerEdgeKind.directCall);
      b.addEdge(
        from: singleHot,
        to: trappedTarget,
        kind: RetainerEdgeKind.entryPoint,
      );
      final solver2 = RetainerSolver(b.build());
      final trappedRes = solver2.findMinimalCutSets(
        {trappedTarget},
        preservedNodes: {singleHot},
        maxK: 3,
      );
      expect(trappedRes.uncuttable, isTrue);
      expect(trappedRes.cutSets, isEmpty);
    });
  });
}

void _registerDifferentialTests() {
  group('Differential soundness verification', () {
    test(
      'rankSingleCuts matches simulateCut byte-for-byte on 40 random '
      'cyclic AND-OR graphs',
      _testRankSingleCutsMatchesSimulateCut,
    );
    test(
      'findMinimalCutSets matches exact brute-force minimal cuts (k <= 3) '
      'on 25 random cyclic AND-OR graphs',
      _testMinimalCutsMatchBruteForce,
    );
    test(
      'findMinimalCutSets with preservedNodes matches exact brute-force '
      'minimal cuts (k <= 3) on 25 random cyclic AND-OR graphs',
      _testPreservedMinimalCutsMatchBruteForce,
    );
    test(
      'Lengauer-Tarjan dominates() matches brute-force node-removal '
      'reachability on 30 random cyclic OR-graphs',
      _testDominatorsMatchBruteForce,
    );
    test(
      'edge cases: already-unreachable, root target, truncation, '
      'unweighted mode, post-cut witnesses, and JSON serialization',
      _testSolverEdgeCases,
    );
  });
}

void _testRankSingleCutsMatchesSimulateCut() {
  for (var seed = 1; seed <= 40; seed++) {
    final graph = _buildRandomCyclicAndOrGraph(
      seed: seed,
      nodeCount: 22,
      edgeCount: 55,
      andGateCount: 4,
    );
    final solver = RetainerSolver(graph);
    final ranked = solver.rankSingleCuts(
      policy: CutPolicy.allCuttable,
      limit: 1000,
      collapseChains: false,
    );
    final rankedByEdge = {for (final r in ranked) r.edgeId: r};

    for (final edge in graph.edges) {
      final cf = solver.simulateCut({edge.id});
      final actual = rankedByEdge[edge.id];
      if (cf.freedNodeCount == 0) {
        expect(
          actual,
          isNull,
          reason: 'seed=$seed edge=${edge.id} should not rank',
        );
      } else {
        expect(
          actual,
          isNotNull,
          reason: 'seed=$seed edge=${edge.id} missed by rankSingleCuts',
        );
        expect(actual!.freedNodeCount, equals(cf.freedNodeCount));
        expect(actual.freedTotalBytes, equals(cf.freedTotalBytes));
        expect(actual.freedUnhitBytes, equals(cf.freedUnhitBytes));
      }
    }

    // Collapsed heads must still match simulateCut byte-for-byte and never
    // contain a downstream edge whose target node is freed by an earlier head.
    final collapsed = solver.rankSingleCuts(
      policy: CutPolicy.allCuttable,
      limit: 25,
    );
    final claimedNodes = <int>{};
    for (final head in collapsed) {
      final cf = solver.simulateCut({head.edgeId});
      expect(head.freedUnhitBytes, equals(cf.freedUnhitBytes));
      expect(head.freedTotalBytes, equals(cf.freedTotalBytes));
      expect(head.freedNodeCount, equals(cf.freedNodeCount));
      final dest = graph.edges[head.edgeId].to;
      expect(claimedNodes.contains(dest), isFalse);
      claimedNodes.addAll(cf.freedNodeIds);
    }
  }
}

void _testMinimalCutsMatchBruteForce() {
  for (var seed = 100; seed < 125; seed++) {
    final graph = _buildRandomCyclicAndOrGraph(
      seed: seed,
      nodeCount: 10,
      edgeCount: 15,
      andGateCount: 2,
    );
    final solver = RetainerSolver(graph);
    final reach = solver.computeReachable();
    final targets = {
      for (var i = graph.nodeCount - 2; i < graph.nodeCount; i++)
        if (reach.isReachable(i) && !graph.nodes[i].isRoot) i,
    };
    if (targets.isEmpty) continue;

    final policy = CutPolicy.boundary;
    final result = solver.findMinimalCutSets(
      targets,
      policy: policy,
      maxK: 3,
      extraDepth: 3,
      maxResults: 200,
    );
    final actualSets = {for (final c in result.cutSets) c.cutEdgeIds.join(',')};
    final expectedSets = _bruteForceMinimalCuts(
      solver,
      targets,
      policy,
      maxK: 3,
    );

    expect(
      actualSets,
      equals(expectedSets),
      reason: 'seed=$seed targets=$targets mismatch vs brute-force',
    );
  }
}

void _testPreservedMinimalCutsMatchBruteForce() {
  for (var seed = 300; seed < 325; seed++) {
    final graph = _buildRandomCyclicAndOrGraph(
      seed: seed,
      nodeCount: 10,
      edgeCount: 16,
      andGateCount: 2,
    );
    final solver = RetainerSolver(graph);
    final reach = solver.computeReachable();
    final targets = {
      for (var i = graph.nodeCount - 2; i < graph.nodeCount; i++)
        if (reach.isReachable(i) && !graph.nodes[i].isRoot) i,
    };
    if (targets.isEmpty) continue;

    final preserved = {
      for (var i = 1; i < 4; i++)
        if (reach.isReachable(i) && !targets.contains(i)) i,
    };
    final policy = CutPolicy.boundary;
    final result = solver.findMinimalCutSets(
      targets,
      policy: policy,
      preservedNodes: preserved,
      maxK: 3,
      extraDepth: 3,
      maxResults: 200,
    );
    final actualSets = {for (final c in result.cutSets) c.cutEdgeIds.join(',')};
    final expectedSets = _bruteForceMinimalCuts(
      solver,
      targets,
      policy,
      preservedNodes: preserved,
      maxK: 3,
    );

    expect(
      actualSets,
      equals(expectedSets),
      reason: 'seed=$seed targets=$targets preserved=$preserved mismatch',
    );
  }
}

void _testDominatorsMatchBruteForce() {
  for (var seed = 200; seed < 230; seed++) {
    final graph = _buildRandomCyclicAndOrGraph(
      seed: seed,
      nodeCount: 20,
      edgeCount: 45,
      andGateCount: 0,
    );
    final solver = RetainerSolver(graph);
    final reach = solver.computeReachable();
    final dom = solver.computeDominators();

    for (var u = 0; u < graph.nodeCount; u++) {
      if (!reach.isReachable(u)) continue;
      final withoutU = _reachableWithoutNode(graph, u);
      for (var v = 0; v < graph.nodeCount; v++) {
        if (!reach.isReachable(v)) continue;
        final expectedDom = u == v || !withoutU.contains(v);
        expect(
          dom.dominates(u, v),
          equals(expectedDom),
          reason: 'seed=$seed u=$u v=$v',
        );
      }
    }
  }
}

void _testSolverEdgeCases() {
  final b = RetainerGraphBuilder();
  final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
  final a = b.addNode(
    kind: RetainerNodeKind.member,
    key: 'app::a',
    libraryUri: 'package:app/a.dart',
    memberName: 'a',
  );
  final c = b.addNode(
    kind: RetainerNodeKind.member,
    key: 'pkg::c',
    libraryUri: 'package:pkg/c.dart',
    memberName: 'c',
  );
  final d = b.addNode(
    kind: RetainerNodeKind.member,
    key: 'pkg::d',
    libraryUri: 'package:pkg/d.dart',
    memberName: 'd',
  );
  final unreachable = b.addNode(
    kind: RetainerNodeKind.member,
    key: 'dead::u',
    libraryUri: 'package:dead/u.dart',
    memberName: 'u',
  );

  b.addEdge(from: root, to: a, kind: RetainerEdgeKind.entryPoint);
  final eAC = b.addEdge(from: a, to: c, kind: RetainerEdgeKind.directCall);
  final eAD = b.addEdge(from: a, to: d, kind: RetainerEdgeKind.directCall);
  b.addEdge(from: c, to: d, kind: RetainerEdgeKind.directCall);

  final graph = b.build();
  final solver = RetainerSolver(graph);

  // Already unreachable target.
  final deadRes = solver.findMinimalCutSets({unreachable});
  expect(deadRes.alreadyUnreachable, isTrue);
  expect(deadRes.cutSets, isEmpty);

  // Root node in targets is uncuttable.
  final rootRes = solver.findMinimalCutSets({root});
  expect(rootRes.uncuttable, isTrue);
  expect(rootRes.cutSets, isEmpty);

  // Truncation via tiny maxSearchNodes.
  final truncRes = solver.findMinimalCutSets({d}, maxSearchNodes: 1);
  expect(truncRes.truncated, isTrue);

  // Unweighted structural mode ranks by freedNodeCount.
  final ranked = solver.rankSingleCuts();
  expect(ranked, isNotEmpty);
  expect(ranked.first.edgeId, equals(eAC));
  expect(ranked.first.freedNodeCount, equals(1));
  expect(ranked.first.toJson(graph)['edgeId'], equals(eAC));

  // Post-cut witness avoids eAD and finds path through c -> d.
  final postCutWitnesses = solver.explainTargets({d}, cutEdges: {eAD});
  expect(postCutWitnesses, hasLength(1));
  expect(postCutWitnesses.single.edgeIds, contains(eAC));
  expect(postCutWitnesses.single.edgeIds, isNot(contains(eAD)));
  expect(postCutWitnesses.single.toJson(graph)['targetNodeId'], equals(d));
  expect(postCutWitnesses.single.format(graph), contains('a'));

  // Cutting both leaves zero witnesses.
  expect(solver.explainTargets({d}, cutEdges: {eAC, eAD}), isEmpty);

  // Counterfactual & CutSearchResult JSON serialization.
  final cutRes = solver.findMinimalCutSets({d}, maxK: 3);
  expect(cutRes.toJson(graph)['cutSets'], isNotEmpty);
  final cf = solver.simulateCut({eAC, eAD});
  expect(cf.toJson(graph)['freedNodeCount'], equals(2));
}

void _registerPerformanceTests() {
  group('Scale & algorithmic bounds on 50,000-edge cyclic graph', () {
    test('reachability, dominators, single-cuts, and k <= 3 search stay '
        'exact and tightly bounded on dense giant-SCC and modular multi-SCC '
        '50k graphs', () {
      for (final modular in [false, true]) {
        final (graph, targets, expectedCut) = _buildLargeSyntheticGraph(
          nodeCount: 15000,
          targetEdgeCount: 50000,
          modularSccs: modular,
        );
        expect(graph.edgeCount, greaterThanOrEqualTo(50000));

        final solver = RetainerSolver(graph);

        final reach = solver.computeReachable();
        expect(reach.reachableNodeCount, greaterThan(10000));

        final dom = solver.computeDominators();
        if (modular) {
          expect(dom.nonTrivialSccCount, greaterThanOrEqualTo(150));
        } else {
          expect(dom.nonTrivialSccCount, greaterThanOrEqualTo(1));
        }

        final singleCuts = solver.rankSingleCuts(limit: 20);
        expect(singleCuts, isNotEmpty);
        for (final top in singleCuts.take(5)) {
          final cf = solver.simulateCut({top.edgeId});
          expect(top.freedUnhitBytes, equals(cf.freedUnhitBytes));
        }

        final cutResult = solver.findMinimalCutSets(
          targets,
          policy: CutPolicy.crossPackage,
          maxK: 3,
        );
        expect(cutResult.truncated, isFalse);
        expect(cutResult.searchNodesVisited, lessThan(500));
        expect(cutResult.coneNodeCount, lessThan(graph.nodeCount));
        expect(cutResult.cutSets, isNotEmpty);
        expect(
          cutResult.cutSets.first.cutEdgeIds,
          unorderedEquals(expectedCut),
        );
      }
    });
  });
}

RetainerGraph _buildRandomCyclicAndOrGraph({
  required int seed,
  required int nodeCount,
  required int edgeCount,
  required int andGateCount,
}) {
  final rng = math.Random(seed);
  final b = RetainerGraphBuilder();
  b.addNode(kind: RetainerNodeKind.root, key: 'root');
  final gateStart = nodeCount - andGateCount - 2;
  for (var i = 1; i < nodeCount; i++) {
    final isGate = i >= gateStart && i < gateStart + andGateCount;
    b.addNode(
      kind: isGate ? RetainerNodeKind.andGate : RetainerNodeKind.member,
      key: isGate ? 'gate::$i' : 'pkg${i % 3}::n$i',
      libraryUri: isGate ? null : 'package:pkg${i % 3}/f.dart',
      memberName: isGate ? null : 'n$i',
      totalBytes: isGate ? 0 : (i * 100),
      unhitBytes: isGate ? 0 : (i.isEven ? i * 100 : 0),
    );
  }
  // Wire two incoming edges per AND-gate from earlier nodes.
  for (var g = gateStart; g < gateStart + andGateCount; g++) {
    final p1 = rng.nextInt(g);
    var p2 = rng.nextInt(g);
    if (p2 == p1) p2 = (p1 + 1) % g;
    b.addEdge(from: p1, to: g, kind: RetainerEdgeKind.dispatchTarget);
    b.addEdge(from: p2, to: g, kind: RetainerEdgeKind.dispatchTarget);
  }
  // Add random member/cycle edges (including back-edges).
  for (var e = 0; e < edgeCount; e++) {
    final from = rng.nextInt(nodeCount);
    final to = 1 + rng.nextInt(nodeCount - 1);
    if (to >= gateStart && to < gateStart + andGateCount) continue;
    final kind = from >= gateStart && from < gateStart + andGateCount
        ? RetainerEdgeKind.dispatchTarget
        : RetainerEdgeKind.directCall;
    b.addEdge(from: from, to: to, kind: kind);
  }
  return b.build();
}

Set<String> _bruteForceMinimalCuts(
  RetainerSolver solver,
  Set<int> targets,
  CutPolicy policy, {
  Set<int> preservedNodes = const {},
  required int maxK,
}) {
  final graph = solver.graph;
  final cuttable = [
    for (final e in graph.edges)
      if (policy.isCuttable(graph, e, targetNodes: targets)) e.id,
  ];
  final valid = <List<int>>[];

  bool isValidCut(Set<int> cut) {
    final reach = solver.computeReachable(cutEdges: cut);
    for (final t in targets) {
      if (reach.isReachable(t)) return false;
    }
    for (final p in preservedNodes) {
      if (!reach.isReachable(p)) return false;
    }
    return true;
  }

  void search(int start, int targetLen, List<int> cur) {
    if (cur.length == targetLen) {
      final cutSet = cur.toSet();
      if (!isValidCut(cutSet)) return;
      for (final existing in valid) {
        if (existing.every(cutSet.contains)) return;
      }
      valid.add(List<int>.from(cur));
      return;
    }
    for (var i = start; i <= cuttable.length - (targetLen - cur.length); i++) {
      cur.add(cuttable[i]);
      search(i + 1, targetLen, cur);
      cur.removeLast();
    }
  }

  for (var k = 1; k <= maxK; k++) {
    search(0, k, <int>[]);
  }
  return {for (final c in valid) (List<int>.from(c)..sort()).join(',')};
}

Set<int> _reachableWithoutNode(RetainerGraph graph, int blockedNode) {
  final visited = <int>{};
  final queue = <int>[];
  for (final r in graph.rootIds) {
    if (r != blockedNode && visited.add(r)) queue.add(r);
  }
  while (queue.isNotEmpty) {
    final u = queue.removeLast();
    for (final edge in graph.outgoingEdges(u)) {
      if (edge.to != blockedNode && visited.add(edge.to)) {
        queue.add(edge.to);
      }
    }
  }
  return visited;
}

(RetainerGraph, Set<int>, List<int>) _buildLargeSyntheticGraph({
  required int nodeCount,
  required int targetEdgeCount,
  bool modularSccs = false,
}) {
  final rng = math.Random(42);
  final b = RetainerGraphBuilder();
  final root = b.addNode(kind: RetainerNodeKind.root, key: 'root::program');
  final main = b.addNode(
    kind: RetainerNodeKind.member,
    key: 'app::main',
    libraryUri: 'package:app/main.dart',
    memberName: 'main',
  );
  b.addEdge(from: root, to: main, kind: RetainerEdgeKind.entryPoint);

  // Core cyclic framework graph (~nodeCount - 60 nodes).
  final coreCount = nodeCount - 60;
  for (var i = 2; i < coreCount; i++) {
    b.addNode(
      kind: RetainerNodeKind.member,
      key: 'fw::m$i',
      libraryUri: 'package:framework/mod_${i % 20}.dart',
      memberName: 'm$i',
      totalBytes: 120 + (i % 500),
      unhitBytes: i % 5 == 0 ? 120 + (i % 500) : 0,
    );
  }
  // Spanning tree so all core nodes are reachable.
  for (var i = 2; i < coreCount; i++) {
    final isEntry = i < 12;
    final parent = isEntry ? main : 2 + rng.nextInt(i - 2);
    b.addEdge(
      from: parent,
      to: i,
      kind: isEntry ? RetainerEdgeKind.entryPoint : RetainerEdgeKind.directCall,
    );
  }
  // Add 150 cyclic SCCs + 20 AND-gates inside the framework.
  for (var c = 0; c < 150; c++) {
    final base = 20 + c * 60;
    b.addEdge(from: base, to: base + 1, kind: RetainerEdgeKind.directCall);
    b.addEdge(from: base + 1, to: base + 2, kind: RetainerEdgeKind.directCall);
    b.addEdge(from: base + 2, to: base, kind: RetainerEdgeKind.directCall);
  }
  for (var g = 0; g < 20; g++) {
    final alloc = b.addNode(
      kind: RetainerNodeKind.classAlloc,
      key: 'alloc::Widget$g',
      libraryUri: 'package:framework/w.dart',
      className: 'Widget$g',
    );
    final sel = b.addNode(
      kind: RetainerNodeKind.selector,
      key: 'sel::build$g',
      memberName: 'build$g',
    );
    b.addEdge(from: 2 + g * 5, to: alloc, kind: RetainerEdgeKind.allocation);
    b.addEdge(from: 3 + g * 5, to: sel, kind: RetainerEdgeKind.selectorCall);
    b.addDispatchAndGate(
      classAllocId: alloc,
      selectorId: sel,
      targetMemberId: 100 + g * 5,
    );
  }

  // Dedicated 3-root cold target cluster in package:cold_target.
  final targetIds = <int>{};
  for (var t = 0; t < 15; t++) {
    final id = b.addNode(
      kind: RetainerNodeKind.member,
      key: 'cold_target::f$t',
      libraryUri: 'package:cold_target/cold.dart',
      memberName: 'f$t',
      totalBytes: 2000,
      unhitBytes: 2000,
    );
    targetIds.add(id);
  }
  final targetList = targetIds.toList();
  for (var i = 1; i < targetList.length; i++) {
    b.addEdge(
      from: targetList[i - 1],
      to: targetList[i],
      kind: RetainerEdgeKind.directCall,
    );
  }
  final cut1 = b.addEdge(
    from: 10,
    to: targetList[0],
    kind: RetainerEdgeKind.directCall,
  );
  final cut2 = b.addEdge(
    from: 200,
    to: targetList[5],
    kind: RetainerEdgeKind.platformBranch,
  );
  final cut3 = b.addEdge(
    from: 400,
    to: targetList[10],
    kind: RetainerEdgeKind.constRef,
  );

  // Fill remaining edges inside package:framework up to targetEdgeCount.
  while (b.edgeCount < targetEdgeCount) {
    var u = 2 + rng.nextInt(coreCount - 2);
    var v = 2 + rng.nextInt(coreCount - 2);
    if (u == v) continue;
    if (modularSccs && u > v) {
      final tmp = u;
      u = v;
      v = tmp;
    }
    b.addEdge(from: u, to: v, kind: RetainerEdgeKind.directCall);
  }
  return (b.build(), targetIds, [cut1, cut2, cut3]);
}
