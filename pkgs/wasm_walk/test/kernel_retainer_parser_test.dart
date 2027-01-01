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

import 'dart:io';

import 'package:test/test.dart';
import 'package:wasm_walk/src/kernel_retainer_parser.dart';
import 'package:wasm_walk/src/retainer_graph.dart';
import 'package:wasm_walk/src/retainer_solver.dart';

void main() {
  group('parseKernelRetainerDump', () {
    test('parses main, table-selector header, entry pragmas, and ignores '
        'core::pragma as a runtime allocation', () {
      const dump = '''
main = main::main;
 [@vm.table-selector.metadata=Instance of 'TableSelectorMetadata']library from "package:app/main.dart" as main {
  import "dart:core";
  additionalExports = (
    core::Object
  )

  @#C3
  static method exported() → void {
    main::_helper();
  }

  static method _helper() → void {}

  static method main() → void {
    main::_used();
  }

  static method _used() → void {}
  static method _dead() → void {}
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class pragma extends core::Object {
    const constructor •() → core::pragma;
  }
}
constants  {
  #C1 = "wasm:export"
  #C2 = null
  #C3 = core::pragma {name:#C1, options:#C2}
}
''';

      final result = parseKernelRetainerDump(dump);
      final graph = result.graph;
      final reach = RetainerSolver(graph).computeReachable();

      expect(result.mainMemberKey, 'package:app/main.dart::main');
      expect(result.stats.libraryCount, 2);
      expect(result.stats.classCount, 2);
      expect(result.stats.constantCount, 3);
      expect(result.stats.entryPointCount, greaterThanOrEqualTo(2));

      expect(
        reach.isReachable(graph.nodeIdByKey('package:app/main.dart::main')!),
        isTrue,
      );
      expect(
        reach.isReachable(graph.nodeIdByKey('package:app/main.dart::_used')!),
        isTrue,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::exported')!,
        ),
        isTrue,
      );
      expect(
        reach.isReachable(graph.nodeIdByKey('package:app/main.dart::_helper')!),
        isTrue,
      );
      expect(
        reach.isReachable(graph.nodeIdByKey('package:app/main.dart::_dead')!),
        isFalse,
      );
      expect(graph.nodeIdByKey('alloc::dart:core::pragma'), isNull);
    });

    test('models virtual dispatch as AND-OR hyperedges where cutting either '
        'allocation or selector disconnects the concrete method', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  abstract class Animal extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasNonThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:1,getterSelectorId:2]
    abstract method speak() → void;
  }
  class Dog extends main::Animal {
    synthetic constructor •() → main::Dog
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:1,getterSelectorId:2]
    method speak() → void {
      main::_bark();
    }
  }
  class Cat extends main::Animal {
    synthetic constructor •() → main::Cat
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:1,getterSelectorId:2]
    method speak() → void {}
  }

  static method _bark() → void {}

  static method makeDog() → main::Animal
    return new main::Dog::•();

  static method invokeSpeak(final main::Animal a) → void {
    a.{main::Animal::speak}(){() → void};
  }

  static method main() → void {
    final main::Animal d = main::makeDog();
    main::invokeSpeak(d);
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final solver = RetainerSolver(graph);
      final reach = solver.computeReachable();

      final dogSpeak = graph.nodeIdByKey('package:app/main.dart::Dog.speak')!;
      final catSpeak = graph.nodeIdByKey('package:app/main.dart::Cat.speak')!;
      final bark = graph.nodeIdByKey('package:app/main.dart::_bark')!;

      expect(reach.isReachable(dogSpeak), isTrue);
      expect(reach.isReachable(bark), isTrue);
      // Cat is never allocated, so Cat.speak must stay unreachable even though
      // Selector(.speak) is called!
      expect(reach.isReachable(catSpeak), isFalse);

      // Abstract Animal.speak should not be emitted as a concrete member node.
      expect(graph.nodeIdByKey('package:app/main.dart::Animal.speak'), isNull);

      // Cutting EITHER makeDog -> Alloc(Dog) OR invokeSpeak -> Selector(.speak)
      // must disconnect Dog.speak and _bark.
      final cuts = solver.findMinimalCutSets(
        {bark},
        policy: CutPolicy.boundary,
        maxK: 2,
      );
      expect(cuts.cutSets, isNotEmpty);
      expect(cuts.cutSets.every((c) => c.cutSize == 1), isTrue);

      final cutEdgeKinds = {
        for (final cs in cuts.cutSets) graph.edges[cs.cutEdgeIds.single].kind,
      };
      expect(cutEdgeKinds, contains(RetainerEdgeKind.allocation));
      expect(cutEdgeKinds, contains(RetainerEdgeKind.selectorCall));
    });

    test('parses generic class extends without being fooled by type-parameter '
        'bounds, and resolves inherited vtable methods accurately', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  abstract class BaseBox<T extends core::Object? = dynamic> extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:10,getterSelectorId:11]
    method compute() → void {
      main::_baseWork();
    }
  }
  class InheritingBox<E extends core::Object? = dynamic> extends main::BaseBox<main::InheritingBox::E%> {
    synthetic constructor •() → main::InheritingBox<main::InheritingBox::E%>
      : super core::Object::•()
      ;
  }
  class OverridingBox<E extends core::Object? = dynamic> extends main::BaseBox<main::OverridingBox::E%> {
    synthetic constructor •() → main::OverridingBox<main::OverridingBox::E%>
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:10,getterSelectorId:11]
    method compute() → void {
      main::_overrideWork();
    }
  }

  static method _baseWork() → void {}
  static method _overrideWork() → void {}

  static method main() → void {
    final main::BaseBox<core::Object?> a = new main::InheritingBox::•<core::Object?>();
    final main::BaseBox<core::Object?> b = new main::OverridingBox::•<core::Object?>();
    a.{main::BaseBox::compute}(){() → void};
    b.{main::BaseBox::compute}(){() → void};
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final solver = RetainerSolver(graph);
      final reach = solver.computeReachable();

      final baseWork = graph.nodeIdByKey('package:app/main.dart::_baseWork')!;
      final overrideWork = graph.nodeIdByKey(
        'package:app/main.dart::_overrideWork',
      )!;
      expect(reach.isReachable(baseWork), isTrue);
      expect(reach.isReachable(overrideWork), isTrue);

      // Cutting Alloc(InheritingBox) must disconnect BaseBox.compute/_baseWork
      // even though OverridingBox is still allocated (because OverridingBox
      // overrides compute).
      final allocInheriting = graph.nodeIdByKey(
        'alloc::package:app/main.dart::InheritingBox',
      )!;
      final allocEdge = graph.incomingEdges(allocInheriting).single.id;
      final sim = solver.simulateCut({allocEdge});
      expect(sim.freedNodeIds, contains(baseWork));
      expect(sim.freedNodeIds, isNot(contains(overrideWork)));
    });

    test(
      'handles direct-call metadata with closures, nullable ??, nested '
      'operator brackets [], setters, and devirtualized allocation gates',
      () {
        const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class Store extends core::Object {
    synthetic constructor •() → main::Store
      : super core::Object::•()
      ;

    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:20]
    operator [](final core::int i) → core::int
      return i;

    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:21]
    set value(final core::int v) → void {
      main::_onSet();
    }

    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,getterSelectorId:22]
    get value() → core::int
      return main::_onGet();
  }

  static method _onSet() → void {}
  static method _onGet() → core::int
    return 1;
  static method _closureTarget() → void {}

  static method main() → void {
    final main::Store s = new main::Store::•();
    [@vm.direct-call.metadata=library package:app/main.dart::Store.[]] s.{main::Store::[]}(0){(core::int) → core::int};
    [@vm.direct-call.metadata=library package:app/main.dart::Store.value??] s.{main::Store::value} = 42;
    [@vm.direct-call.metadata=library package:app/main.dart::Store.value] s.{main::Store::value}{core::int};
    [@vm.direct-call.metadata=closure 0 in library package:app/main.dart::_closureTarget] (#C1)();
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class int extends core::Object {}
}
constants  {
  #C1 = static-tearoff main::_closureTarget
}
''';

        final graph = parseKernelRetainerDump(dump).graph;
        final solver = RetainerSolver(graph);
        final reach = solver.computeReachable();

        final opIdx = graph.nodeIdByKey('package:app/main.dart::Store.[]')!;
        final onSet = graph.nodeIdByKey('package:app/main.dart::_onSet')!;
        final onGet = graph.nodeIdByKey('package:app/main.dart::_onGet')!;
        final closureTarget = graph.nodeIdByKey(
          'package:app/main.dart::_closureTarget',
        )!;

        expect(reach.isReachable(opIdx), isTrue);
        expect(reach.isReachable(onSet), isTrue);
        expect(reach.isReachable(onGet), isTrue);
        expect(reach.isReachable(closureTarget), isTrue);

        // Devirtualized non-`this` calls on Store are gated by Alloc(Store):
        // cutting `new Store()` disconnects Store.[], Store.value=, and _onSet.
        final allocStore = graph.nodeIdByKey(
          'alloc::package:app/main.dart::Store',
        )!;
        final allocEdge = graph.incomingEdges(allocStore).single.id;
        final sim = solver.simulateCut({allocEdge});
        expect(sim.freedNodeIds, containsAll([opIdx, onSet, onGet]));
      },
    );

    test('handles dynamic dispatch, transitive constants, tear-offs, super '
        'mixin resolution, field/default initializers, platform branches, '
        'unreachable lines, and memberFileUris', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class DynamicTarget extends core::Object {
    synthetic constructor •() → main::DynamicTarget
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:30]
    method ping() → void {
      main::_dynWork();
    }
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:31]
    method staticOnly() → void {}
  }

  class ConstChild extends core::Object /*hasConstConstructor*/  { // from file:///app/lib/part_child.dart
    const constructor •() → main::ConstChild
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:32]
    method run() → void {}
  }

  class Holder extends core::Object {
    final field main::DynamicTarget target = new main::DynamicTarget::•();
    constructor •() → main::Holder
      : super core::Object::•()
      ;
  }

  abstract mixin class MyMixin extends core::Object {
    abstract method init() → void;
  }
  abstract class _MixApp extends core::Object implements main::MyMixin {
    method /* from file:///app/lib/mixin_impl.dart */ init() → void {
      main::_mixinWork();
    }
  }
  class ConcreteWidget extends main::_MixApp {
    synthetic constructor •() → main::ConcreteWidget
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:33]
    method init() → void {
      super.{main::MyMixin::init}();
    }
  }

  static final field core::int eager = main::_computeEager();
  static method _computeEager() → core::int
    return 7;
  static method _dynWork() → void {}
  static method _mixinWork() → void {}
  static method _deadBranch() → void {}
  static method _iosOnly() → void {}
  static method _tearOffFn() → void {}
  static extension-type-member method _Slice|[]() → core::int
    return 0;

  static method withDefault([final main::ConstChild c = #C2]) → void {
    c.{main::ConstChild::run}(){() → void};
  }

  static method callDyn(final dynamic x) → void {
    x{dynamic}.ping();
    x{dynamic}.staticOnly();
  }

  static method checkPlatform(final pla::TargetPlatform p) → void {
    switch(p) /* isExplicitlyExhaustive, pla::TargetPlatform */ {
      case #C5:
        main::_iosOnly();
    }
  }

  static method main() → void {
    final main::Holder h = new main::Holder::•();
    main::callDyn(h);
    final main::ConcreteWidget w = new main::ConcreteWidget::•();
    w.{main::ConcreteWidget::init}(){() → void};
    main::withDefault();
    main::eager;
    #C4;
    main::_Slice|[]();
    main::checkPlatform(#C5);
    [@vm.unreachable.metadata=...] main::_deadBranch();
  }
}
library from "package:flutter/src/foundation/platform.dart" as pla {
  class TargetPlatform extends core::Object /*isEnum*/  {}
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class int extends core::Object {}
}
constants  {
  #C1 = main::ConstChild {}
  #C2 = <main::ConstChild>[#C1]
  #C3 = static-tearoff main::_tearOffFn
  #C4 = <core::Object>[#C3]
  #C5 = pla::TargetPlatform {}
}
''';

      final parsed = parseKernelRetainerDump(dump);
      final graph = parsed.graph;
      final reach = RetainerSolver(graph).computeReachable();

      // Dynamic dispatch reaches ping() (calledDynamically=true) but NOT
      // staticOnly() (methodOrSetterCalledDynamically:false).
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_dynWork')!,
        ),
        isTrue,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::DynamicTarget.staticOnly')!,
        ),
        isFalse,
      );

      // Transitive ListConstant -> ConstChild allocates ConstChild via
      // defaultParam edge, enabling ConstChild.run.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::ConstChild.run')!,
        ),
        isTrue,
      );
      final withDefaultId = graph.nodeIdByKey(
        'package:app/main.dart::withDefault',
      )!;
      expect(
        graph
            .outgoingEdges(withDefaultId)
            .any((e) => e.kind == RetainerEdgeKind.defaultParam),
        isTrue,
      );

      // Transitive ListConstant -> static-tearoff reaches _tearOffFn.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_tearOffFn')!,
        ),
        isTrue,
      );

      // super.{MyMixin::init}() resolves to concrete _MixApp.init ->
      // _mixinWork.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_mixinWork')!,
        ),
        isTrue,
      );

      // Static field read -> fieldInit -> _computeEager; instance field
      // initializer -> DynamicTarget allocation.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_computeEager')!,
        ),
        isTrue,
      );

      // Extension-type operator `_Slice|[]` is reached.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_Slice|[]')!,
        ),
        isTrue,
      );

      // TargetPlatform switch classifies outgoing edge as platformBranch.
      final checkPlatformId = graph.nodeIdByKey(
        'package:app/main.dart::checkPlatform',
      )!;
      final iosOnlyId = graph.nodeIdByKey('package:app/main.dart::_iosOnly')!;
      expect(reach.isReachable(iosOnlyId), isTrue);
      expect(
        graph
            .outgoingEdges(checkPlatformId)
            .any(
              (e) =>
                  e.to == iosOnlyId &&
                  e.kind == RetainerEdgeKind.platformBranch,
            ),
        isTrue,
      );

      // Unreachable statement skipped.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_deadBranch')!,
        ),
        isFalse,
      );

      // Part/patch file URIs recorded cleanly.
      final mixInitId = graph.nodeIdByKey(
        'package:app/main.dart::_MixApp.init',
      )!;
      expect(
        parsed.memberFileUris[mixInitId],
        'file:///app/lib/mixin_impl.dart',
      );
      final childRunId = graph.nodeIdByKey(
        'package:app/main.dart::ConstChild.run',
      )!;
      expect(
        parsed.memberFileUris[childRunId],
        'file:///app/lib/part_child.dart',
      );
    });

    test('reconstructs cross-package cuts on a Flutter Material -> Cupertino '
        '-> MCU retention fixture', () {
      const dump = '''
main = app::main;
library from "package:app/main.dart" as app {
  static method main() → void {
    mat::Theme::build();
    mat::Theme::of();
  }
}
library from "package:material_ui/src/theme.dart" as mat {
  class Theme extends core::Object {
    static method build() → void {
      new cup::CupertinoTheme::•();
    }
    static method of() → void {
      new mat::CupertinoBasedMaterialThemeData::•();
    }
  }
  class CupertinoBasedMaterialThemeData extends core::Object {
    constructor •() → mat::CupertinoBasedMaterialThemeData
      : super core::Object::•() {
        mcu::DynamicScheme::build();
      }
  }
}
library from "package:cupertino_ui/src/theme.dart" as cup {
  class CupertinoTheme extends core::Object {
    constructor •() → cup::CupertinoTheme
      : super core::Object::•()
      ;
  }
}
library from "package:material_color_utilities/scheme.dart" as mcu {
  class DynamicScheme extends core::Object {
    static method build() → void {}
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final parsed = parseKernelRetainerDump(dump);
      final graph = parsed.graph;
      final mcuId = graph.nodeIdByKey(
        'package:material_color_utilities/scheme.dart::DynamicScheme.build',
      )!;
      final weighted = graph.withNodeWeights({
        mcuId: (totalBytes: 17000, unhitBytes: 17000),
      });
      final solver = RetainerSolver(weighted);
      final cuts = solver.findMinimalCutSets(
        {mcuId},
        policy: CutPolicy.crossPackage,
        maxK: 2,
      );

      expect(cuts.cutSets, isNotEmpty);
      final best = cuts.cutSets.first;
      expect(best.cutSize, 1);
      expect(best.freedUnhitBytes, 17000);
      final edge = weighted.edges[best.cutEdgeIds.single];
      expect(edge.isCrossPackage, isTrue);
    });

    test(
      'parseKernelRetainerFile throws FileSystemException for missing file',
      () {
        expect(
          () => parseKernelRetainerFile('/nonexistent/path/after_tfa.txt'),
          throwsA(isA<FileSystemException>()),
        );
      },
    );

    test('is/as type tests do not falsely allocate concrete classes', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class Ghost extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:50]
    method haunt() → void {}
  }

  static method inspect(final core::Object x) → void {
    if(x is main::Ghost) {
      (x as main::Ghost).{main::Ghost::haunt}(){() → void};
    }
  }

  static method main() → void {
    main::inspect(new core::Object::•());
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::Ghost.haunt')!,
        ),
        isFalse,
      );
    });

    test('wires abstract class instance field initializers from '
        'super constructors', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class Payload extends core::Object {
    synthetic constructor •() → main::Payload
      : super core::Object::•()
      ;
  }
  abstract class BaseLayer extends core::Object {
    field main::Payload bounds = new main::Payload::•();
    constructor •() → main::BaseLayer
      : super core::Object::•()
      ;
  }
  class ConcreteLayer extends main::BaseLayer {
    constructor •() → main::ConcreteLayer
      : super main::BaseLayer::•()
      ;
  }

  static method main() → void {
    new main::ConcreteLayer::•();
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      final boundsField = graph.nodeIdByKey(
        'package:app/main.dart::BaseLayer.bounds',
      )!;
      final allocPayload = graph.nodeIdByKey(
        'alloc::package:app/main.dart::Payload',
      )!;
      expect(reach.isReachable(boundsField), isTrue);
      expect(reach.isReachable(allocPayload), isTrue);
    });

    test('devirtualized instance field writes do not fall through to full '
        'virtual table selectors', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class BoxA extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:77,getterSelectorId:78]
    field core::int slot = 0;
    synthetic constructor •() → main::BoxA
      : super core::Object::•()
      ;
    method update() → void {
      [@vm.direct-call.metadata=library package:app/main.dart::BoxA.slot] this.{main::BoxA::slot} = 9;
    }
  }
  class BoxB extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,hasTearOffUses:false,methodOrSetterSelectorId:77,getterSelectorId:78]
    set slot(final core::int v) → void {
      main::_unrelatedBoxBSetter();
    }
    synthetic constructor •() → main::BoxB
      : super core::Object::•()
      ;
  }

  static method _unrelatedBoxBSetter() → void {}

  static method main() → void {
    final main::BoxA a = new main::BoxA::•();
    new main::BoxB::•();
    [@vm.direct-call.metadata=library package:app/main.dart::BoxA.update] a.{main::BoxA::update}(){() → void};
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class int extends core::Object {}
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      // BoxA.update wrote to this.slot via direct-call metadata, so the shared
      // virtual selector 77 must NOT fire BoxB.slot=.
      expect(reach.isReachable(graph.nodeIdByKey('sel::method::77')!), isFalse);
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_unrelatedBoxBSetter')!,
        ),
        isFalse,
      );
    });

    test('resolves static class setters and top-level setters on '
        'assignment', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class PlatformRegistry extends core::Object {
    static set instance(final core::Object v) → void {
      main::_registeredStatic();
    }
  }

  static set globalHook(final core::Object v) → void {
    main::_registeredTopLevel();
  }

  static method _registeredStatic() → void {}
  static method _registeredTopLevel() → void {}

  static method main() → void {
    main::PlatformRegistry::instance = new core::Object::•();
    main::globalHook = new core::Object::•();
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      expect(
        reach.isReachable(
          graph.nodeIdByKey(
            'package:app/main.dart::PlatformRegistry.instance=',
          )!,
        ),
        isTrue,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_registeredStatic')!,
        ),
        isTrue,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::globalHook=')!,
        ),
        isTrue,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_registeredTopLevel')!,
        ),
        isTrue,
      );
    });

    test('devirtualized {dynamic} accesses do not fire global dynamic '
        'selectors', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class BufA extends core::Object {
    synthetic constructor •() → main::BufA
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,hasThisUses:false,getterSelectorId:90]
    get length() → core::int
      return 1;
  }
  class BufB extends core::Object {
    synthetic constructor •() → main::BufB
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,hasThisUses:false,getterSelectorId:91]
    get length() → core::int
      return main::_unrelatedLength();
  }

  static method _unrelatedLength() → core::int
    return 2;

  static method readLen(final dynamic indexable) → core::int
    return [@vm.direct-call.metadata=library package:app/main.dart::BufA.length] indexable{dynamic}.length;

  static method main() → void {
    final main::BufA a = new main::BufA::•();
    new main::BufB::•();
    main::readLen(a);
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class int extends core::Object {}
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::BufA.length')!,
        ),
        isTrue,
      );
      // Because indexable{dynamic}.length had direct-call metadata targeting
      // BufA.length, sel::dyn::getter::length must NOT fire BufB.length!
      expect(
        reach.isReachable(graph.nodeIdByKey('sel::dyn::getter::length')!),
        isFalse,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_unrelatedLength')!,
        ),
        isFalse,
      );
    });

    test('single-line TargetPlatform comparison with net <= 0 braces does not '
        'lock platformBranch onto subsequent statements', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  static method _insidePlatform() → void {}
  static method _afterPlatform() → void {}
  static method _stringLiteralLine() → void {}

  static method build(final pla::TargetPlatform platform) → void {
    {
      final core::int x = 1;
    } =>#C1 in let final core::bool #t1 = platform{pla::TargetPlatform} == #C1 in main::_insidePlatform();
    main::_afterPlatform();
    final core::String s = "TargetPlatform == foo /* { */";
    main::_stringLiteralLine();
  }

  static method main() → void {
    main::build(#C1);
  }
}
library from "package:flutter/src/foundation/platform.dart" as pla {
  class TargetPlatform extends core::Object {}
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class bool extends core::Object {}
  class int extends core::Object {}
  class String extends core::Object {}
}
constants  {
  #C1 = pla::TargetPlatform {}
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final buildId = graph.nodeIdByKey('package:app/main.dart::build')!;
      final insideId = graph.nodeIdByKey(
        'package:app/main.dart::_insidePlatform',
      )!;
      final afterId = graph.nodeIdByKey(
        'package:app/main.dart::_afterPlatform',
      )!;
      final stringId = graph.nodeIdByKey(
        'package:app/main.dart::_stringLiteralLine',
      )!;

      final edgesByTarget = {
        for (final e in graph.outgoingEdges(buildId)) e.to: e.kind,
      };
      expect(edgesByTarget[insideId], RetainerEdgeKind.platformBranch);
      expect(edgesByTarget[afterId], RetainerEdgeKind.directCall);
      expect(edgesByTarget[stringId], RetainerEdgeKind.directCall);
    });

    test('static and factory callers do not bypass Alloc(C) AND-gates on '
        'same-class devirtualized instance calls', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  class NeverAllocated extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:95]
    method work() → void {
      main::_workBody();
    }

    static method inspectStatic(final main::NeverAllocated? x) → void {
      [@vm.direct-call.metadata=library package:app/main.dart::NeverAllocated.work] x!.{main::NeverAllocated::work}(){() → void};
    }

    static factory inspectFactory(final main::NeverAllocated? x) → main::NeverAllocated? {
      [@vm.direct-call.metadata=library package:app/main.dart::NeverAllocated.work] x!.{main::NeverAllocated::work}(){() → void};
      return null;
    }
  }

  static method _workBody() → void {}

  static method main() → void {
    main::NeverAllocated::inspectStatic(null);
    main::NeverAllocated::inspectFactory(null);
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();

      // Neither inspectStatic nor inspectFactory allocates NeverAllocated, so
      // NeverAllocated.work must remain gated behind Alloc(NeverAllocated).
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::NeverAllocated.work')!,
        ),
        isFalse,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_workBody')!,
        ),
        isFalse,
      );
    });

    test('shared table selectors omit libraryUri and compute isCrossPackage '
        'from caller and interface target', () {
      const dump = '''
main = a::main;
library from "package:pkg_a/a.dart" as a {
  abstract class IfaceA extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:100]
    abstract method run() → void;
  }
  class ImplA extends a::IfaceA {
    synthetic constructor •() → a::ImplA
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:100]
    method run() → void {}
  }
  static method callSamePkg(final a::IfaceA x) → void {
    x.{a::IfaceA::run}(){() → void};
  }
  static method callCrossPkg(final b::IfaceB y) → void {
    y.{b::IfaceB::run}(){() → void};
  }
  static method main() → void {
    a::callSamePkg(new a::ImplA::•());
    a::callCrossPkg(new b::ImplB::•());
  }
}
library from "package:pkg_b/b.dart" as b {
  abstract class IfaceB extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:100]
    abstract method run() → void;
  }
  class ImplB extends b::IfaceB {
    synthetic constructor •() → b::ImplB
      : super core::Object::•()
      ;
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:100]
    method run() → void {}
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final selNode = graph.nodeByKey('sel::method::100')!;
      expect(selNode.libraryUri, isNull);

      final sameId = graph.nodeIdByKey('package:pkg_a/a.dart::callSamePkg')!;
      final crossId = graph.nodeIdByKey('package:pkg_a/a.dart::callCrossPkg')!;
      final sameEdge = graph
          .outgoingEdges(sameId)
          .singleWhere((e) => e.to == selNode.id);
      final crossEdge = graph
          .outgoingEdges(crossId)
          .singleWhere((e) => e.to == selNode.id);

      expect(sameEdge.isCrossPackage, isFalse);
      expect(crossEdge.isCrossPackage, isTrue);
    });

    test('handles truncated [@ metadata and single-quoted brackets without '
        'throwing RangeError', () {
      const dump = '''
main = main::main;
library from "package:app/main.dart" as main {
  static method _afterQuote() → void {}

  static method main() → void {
    [@
    [@vm.direct-call.metadata=truncated
    [@] main::_afterQuote();
    [@vm.inferred-type.metadata=Instance of 'Foo[bar]'] main::_afterQuote();
  }
}
''';

      final graph = parseKernelRetainerDump(dump).graph;
      final reach = RetainerSolver(graph).computeReachable();
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_afterQuote')!,
        ),
        isTrue,
      );
    });

    test('handles single-line empty class/extension, sealed classes, nested '
        'mixin generics, empty input, and CRLF line endings', () {
      expect(parseKernelRetainerDump('').graph.nodeCount, 1);

      final dump =
          '''
main = main::main;
library from "package:app/main.dart" as main {
  class Empty {}
  extension EmptyExt on core::Object {}
  sealed class SealedBase extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:110]
    method ping() → void {
      main::_sealedWork();
    }
  }
  class SealedChild extends main::SealedBase {
    synthetic constructor •() → main::SealedChild
      : super core::Object::•()
      ;
  }
  abstract mixin class ExtraMixin extends core::Object {
    [@vm.procedure-attributes.metadata=methodOrSetterCalledDynamically:false,getterCalledDynamically:false,hasThisUses:false,methodOrSetterSelectorId:111]
    method mixOp() → void {
      main::_mixinWork();
    }
  }
  class NestedMix = core::Map<core::String, core::List<core::int>> with main::ExtraMixin {
    synthetic constructor •() → main::NestedMix
      : super core::Object::•()
      ;
  }
  static method _sealedWork() → void {}
  static method _mixinWork() → void {}
  static method main() → void {
    final main::SealedBase s = new main::SealedChild::•();
    s.{main::SealedBase::ping}(){() → void};
    final main::NestedMix m = new main::NestedMix::•();
    m.{main::ExtraMixin::mixOp}(){() → void};
  }
}
library dart.core from "dart:core" as core {
  class Object {
    const constructor •() → core::Object;
  }
  class Map<K extends core::Object? = dynamic, V extends core::Object? = dynamic> extends core::Object {}
  class List<E extends core::Object? = dynamic> extends core::Object {}
  class String extends core::Object {}
  class int extends core::Object {}
}
'''
              .replaceAll('\n', '\r\n');

      final parsed = parseKernelRetainerDump(dump);
      final graph = parsed.graph;
      final reach = RetainerSolver(graph).computeReachable();

      // Empty class & extension did not swallow SealedBase or NestedMix.
      expect(parsed.stats.classCount, 10);
      // SealedBase is treated as abstract (not directly allocated), while
      // SealedChild inherits SealedBase.ping.
      expect(
        graph.nodeIdByKey('alloc::package:app/main.dart::SealedBase'),
        isNull,
      );
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_sealedWork')!,
        ),
        isTrue,
      );
      // Nested generics in mixin application resolved ExtraMixin properly.
      expect(
        reach.isReachable(
          graph.nodeIdByKey('package:app/main.dart::_mixinWork')!,
        ),
        isTrue,
      );
    });
  });
}
