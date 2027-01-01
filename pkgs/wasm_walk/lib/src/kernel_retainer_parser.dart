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

import 'retainer_graph.dart';

/// Canonical node key for the synthetic program root in parsed Kernel graphs.
const String programRootKey = 'root::program';

/// Builds the canonical [RetainerNode.key] for a Dart member node.
String kernelMemberKey(
  String libraryUri,
  String? className,
  String memberName,
) => className == null || className.isEmpty
    ? '$libraryUri::$memberName'
    : '$libraryUri::$className.$memberName';

/// Builds the canonical [RetainerNode.key] for a concrete class allocation
/// node.
String kernelClassAllocKey(String libraryUri, String className) =>
    'alloc::$libraryUri::$className';

/// Builds the canonical [RetainerNode.key] for a table-dispatch selector node.
String kernelSelectorKey(int selectorId, {required bool isGetter}) =>
    isGetter ? 'sel::getter::$selectorId' : 'sel::method::$selectorId';

/// Builds the canonical [RetainerNode.key] for a dynamic dispatch selector.
String kernelDynamicSelectorKey(String memberName, {required bool isGetter}) =>
    isGetter
    ? 'sel::dyn::getter::$memberName'
    : 'sel::dyn::method::$memberName';

/// Builds the canonical [RetainerNode.key] for a devirtualized instance-call
/// selector gated by receiver allocation.
String kernelDevirtSelectorKey(
  String libraryUri,
  String className,
  String memberName,
) => 'sel::devirt::$libraryUri::$className.$memberName';

/// Summary counters captured while parsing a post-TFA Kernel text dump.
final class KernelParseStats {
  /// Number of `library ... from "<uri>" as <prefix>` blocks parsed.
  final int libraryCount;

  /// Number of `class` declarations parsed across all libraries.
  final int classCount;

  /// Number of concrete top-level and class members emitted as graph nodes.
  final int memberCount;

  /// Number of entries parsed from the trailing `constants { ... }` table.
  final int constantCount;

  /// Number of root entry points (`main`, `@pragma('wasm:export')`, etc.).
  final int entryPointCount;

  /// Number of AND-gate dispatch hyperedges constructed in the graph.
  final int andGateCount;

  /// Wall-clock parse duration in milliseconds.
  final int parseDurationMs;

  /// Creates an immutable [KernelParseStats].
  const KernelParseStats({
    required this.libraryCount,
    required this.classCount,
    required this.memberCount,
    required this.constantCount,
    required this.entryPointCount,
    required this.andGateCount,
    required this.parseDurationMs,
  });

  /// Serializes these statistics to a JSON map.
  Map<String, Object?> toJson() => {
    'libraryCount': libraryCount,
    'classCount': classCount,
    'memberCount': memberCount,
    'constantCount': constantCount,
    'entryPointCount': entryPointCount,
    'andGateCount': andGateCount,
    'parseDurationMs': parseDurationMs,
  };
}

/// Output of parsing a `--dump-kernel-after-tfa` text dump into a
/// [RetainerGraph].
final class KernelParseResult {
  /// Constructed AND-OR post-TFA retainer graph.
  final RetainerGraph graph;

  /// Parse statistics and graph size metrics.
  final KernelParseStats stats;

  /// Optional part/patch source file URIs (`/* from <uri> */`) keyed by
  /// [RetainerNode.id] to assist symbol-to-manifest joining.
  final Map<int, String> memberFileUris;

  /// Canonical key of the program `main` entry point, if present.
  final String? mainMemberKey;

  /// Creates an immutable [KernelParseResult].
  const KernelParseResult({
    required this.graph,
    required this.stats,
    required this.memberFileUris,
    this.mainMemberKey,
  });
}

/// Parses a post-TFA Kernel text dump (produced by `dart2wasm`'s
/// `--dump-kernel-after-tfa`) into an AND-OR [RetainerGraph].
KernelParseResult parseKernelRetainerDump(String source) {
  final sw = Stopwatch()..start();
  final normalized = source.contains('\r')
      ? source.replaceAll('\r\n', '\n').replaceAll('\r', '\n')
      : source;
  final lines = normalized.split('\n');
  final constantsStart = _findConstantsStart(lines);
  final constants = _parseConstantTable(lines, constantsStart);
  final program = _parseProgramStructure(lines, constantsStart, constants);
  final built = _buildRetainerGraph(lines, program, constants);
  sw.stop();

  return KernelParseResult(
    graph: built.graph,
    stats: KernelParseStats(
      libraryCount: program.libraries.length,
      classCount: program.classes.length,
      memberCount: built.concreteMemberCount,
      constantCount: constants.count,
      entryPointCount: built.entryPointCount,
      andGateCount: built.graph.andGateCount,
      parseDurationMs: sw.elapsedMilliseconds,
    ),
    memberFileUris: Map<int, String>.unmodifiable(built.memberFileUris),
    mainMemberKey: built.mainMemberKey,
  );
}

/// Reads [path] from disk and parses it via [parseKernelRetainerDump].
KernelParseResult parseKernelRetainerFile(String path) {
  final file = File(path);
  if (!file.existsSync()) {
    throw FileSystemException('Kernel dump file does not exist', path);
  }
  return parseKernelRetainerDump(file.readAsStringSync());
}

// ---------------------------------------------------------------------------
// Constants table parsing (Pass 1A)
// ---------------------------------------------------------------------------

const Set<String> _entryPointPragmaNames = {
  'wasm:entry-point',
  'wasm:export',
  'wasm:weak-export',
  'wasm:initialize-at-startup',
  'vm:entry-point',
};

enum _ConstantKind {
  primitive,
  instance,
  tearOff,
  ctorTearOff,
  typeLiteral,
  container,
}

final class _ConstantDef {
  final _ConstantKind kind;
  final String? refPrefix;
  final String? refClass;
  final String? refMember;
  final List<String> childConstIds;

  const _ConstantDef({
    required this.kind,
    this.refPrefix,
    this.refClass,
    this.refMember,
    this.childConstIds = const [],
  });
}

final class _ResolvedConstant {
  final Set<(String, String)> allocatedClasses;
  final Set<(String, String?, String)> tearOffMembers;
  final Set<(String, String)> ctorTearOffClasses;

  const _ResolvedConstant({
    required this.allocatedClasses,
    required this.tearOffMembers,
    required this.ctorTearOffClasses,
  });

  static const empty = _ResolvedConstant(
    allocatedClasses: {},
    tearOffMembers: {},
    ctorTearOffClasses: {},
  );
}

final class _ConstantTable {
  final Map<String, _ConstantDef> defs;
  final Map<String, String> pragmaNames;
  final Map<String, _ResolvedConstant> _cache = {};

  _ConstantTable(this.defs, this.pragmaNames);

  int get count => defs.length;

  bool isEntryPointPragma(String constId) =>
      _entryPointPragmaNames.contains(pragmaNames[constId]);

  bool isStartupInitPragma(String constId) =>
      pragmaNames[constId] == 'wasm:initialize-at-startup';

  bool isClassIdPragma(String constId) =>
      pragmaNames[constId] == 'wasm:class-id';

  _ResolvedConstant resolve(String constId) =>
      _resolveWithGuard(constId, <String>{});

  _ResolvedConstant _resolveWithGuard(String constId, Set<String> visiting) {
    final cached = _cache[constId];
    if (cached != null) return cached;
    if (!visiting.add(constId)) return _ResolvedConstant.empty;
    final def = defs[constId];
    if (def == null) return _ResolvedConstant.empty;

    final allocated = <(String, String)>{};
    final tearOffs = <(String, String?, String)>{};
    final ctorClasses = <(String, String)>{};
    _collectDirectConstantEffects(def, allocated, tearOffs, ctorClasses);

    for (final childId in def.childConstIds) {
      final child = _resolveWithGuard(childId, visiting);
      allocated.addAll(child.allocatedClasses);
      tearOffs.addAll(child.tearOffMembers);
      ctorClasses.addAll(child.ctorTearOffClasses);
    }
    visiting.remove(constId);

    final result = allocated.isEmpty && tearOffs.isEmpty && ctorClasses.isEmpty
        ? _ResolvedConstant.empty
        : _ResolvedConstant(
            allocatedClasses: allocated,
            tearOffMembers: tearOffs,
            ctorTearOffClasses: ctorClasses,
          );
    _cache[constId] = result;
    return result;
  }

  void _collectDirectConstantEffects(
    _ConstantDef def,
    Set<(String, String)> allocated,
    Set<(String, String?, String)> tearOffs,
    Set<(String, String)> ctorClasses,
  ) {
    if (def.kind == _ConstantKind.instance &&
        def.refPrefix != null &&
        def.refClass != null &&
        def.refClass != 'pragma') {
      allocated.add((def.refPrefix!, def.refClass!));
    } else if (def.kind == _ConstantKind.tearOff &&
        def.refPrefix != null &&
        def.refMember != null) {
      tearOffs.add((def.refPrefix!, def.refClass, def.refMember!));
    } else if (def.kind == _ConstantKind.ctorTearOff &&
        def.refPrefix != null &&
        def.refClass != null &&
        def.refMember != null) {
      tearOffs.add((def.refPrefix!, def.refClass, def.refMember!));
      ctorClasses.add((def.refPrefix!, def.refClass!));
    }
  }
}

final RegExp _constLineRe = RegExp(r'^\s*(#C\d+)\s*=\s*(.+)$');
final RegExp _constRefRe = RegExp(r'#C\d+');
final RegExp _pragmaConstRe = RegExp(r'^\w+::pragma\s*\{name:(#C\d+),');
final RegExp _instConstRe = RegExp(
  r'^([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)(?:<.*>)?\s*\{',
);

int _findConstantsStart(List<String> lines) {
  for (var i = lines.length - 1; i >= 0; i--) {
    final line = lines[i];
    if (line.startsWith('constants') && line.trimRight().endsWith('{')) {
      return i;
    }
  }
  return lines.length;
}

_ConstantTable _parseConstantTable(List<String> lines, int startIndex) {
  final defs = <String, _ConstantDef>{};
  final strings = <String, String>{};
  final rawPragmas = <String, String>{};

  for (var i = startIndex + 1; i < lines.length; i++) {
    final match = _constLineRe.firstMatch(lines[i]);
    if (match == null) continue;
    final id = match.group(1)!;
    final rhs = match.group(2)!.trimRight();
    if (_tryRecordStringOrPragma(id, rhs, strings, rawPragmas)) {
      defs[id] = const _ConstantDef(kind: _ConstantKind.primitive);
      continue;
    }
    defs[id] = _parseConstantRhs(rhs);
  }

  final pragmaNames = <String, String>{
    for (final MapEntry(:key, :value) in rawPragmas.entries)
      key: ?strings[value],
  };
  return _ConstantTable(defs, pragmaNames);
}

bool _tryRecordStringOrPragma(
  String id,
  String rhs,
  Map<String, String> strings,
  Map<String, String> rawPragmas,
) {
  if (rhs.startsWith('"') && rhs.endsWith('"') && rhs.length >= 2) {
    strings[id] = rhs.substring(1, rhs.length - 1);
    return true;
  }
  final pragmaMatch = _pragmaConstRe.firstMatch(rhs);
  if (pragmaMatch != null) {
    rawPragmas[id] = pragmaMatch.group(1)!;
    return true;
  }
  return false;
}

_ConstantDef _parseConstantRhs(String rhs) {
  if (rhs.startsWith('static-tearoff ')) {
    return _parseTearOffConstant(
      rhs.substring('static-tearoff '.length),
      _ConstantKind.tearOff,
    );
  }
  if (rhs.startsWith('constructor-tearoff ')) {
    return _parseTearOffConstant(
      rhs.substring('constructor-tearoff '.length),
      _ConstantKind.ctorTearOff,
    );
  }
  if (rhs.startsWith('redirecting-factory-tearoff ')) {
    return _parseTearOffConstant(
      rhs.substring('redirecting-factory-tearoff '.length),
      _ConstantKind.ctorTearOff,
    );
  }
  if (rhs.startsWith('TypeLiteralConstant(')) {
    return const _ConstantDef(kind: _ConstantKind.typeLiteral);
  }
  final instMatch = _instConstRe.firstMatch(rhs);
  if (instMatch != null) {
    return _ConstantDef(
      kind: _ConstantKind.instance,
      refPrefix: instMatch.group(1),
      refClass: instMatch.group(2),
      childConstIds: _extractConstIds(rhs),
    );
  }
  final children = _extractConstIds(rhs);
  if (children.isNotEmpty) {
    return _ConstantDef(kind: _ConstantKind.container, childConstIds: children);
  }
  return const _ConstantDef(kind: _ConstantKind.primitive);
}

_ConstantDef _parseTearOffConstant(String target, _ConstantKind kind) {
  final parts = target.trim().split('::');
  if (parts.length == 2) {
    return _ConstantDef(
      kind: kind,
      refPrefix: parts[0],
      refMember: _normalizeMemberToken(parts[1], isCtor: false, isSet: false),
    );
  }
  if (parts.length >= 3) {
    return _ConstantDef(
      kind: kind,
      refPrefix: parts[0],
      refClass: parts[1],
      refMember: _normalizeMemberToken(
        parts.sublist(2).join('::'),
        isCtor: kind == _ConstantKind.ctorTearOff,
        isSet: false,
      ),
    );
  }
  return const _ConstantDef(kind: _ConstantKind.primitive);
}

List<String> _extractConstIds(String text) => [
  for (final m in _constRefRe.allMatches(text)) m.group(0)!,
];

// ---------------------------------------------------------------------------
// Pass 1B: Program structure parsing (libraries, classes, members)
// ---------------------------------------------------------------------------

final class _ProcedureAttrs {
  final bool methodOrSetterCalledDynamically;
  final bool getterCalledDynamically;
  final int methodOrSetterSelectorId;
  final int getterSelectorId;

  const _ProcedureAttrs({
    this.methodOrSetterCalledDynamically = false,
    this.getterCalledDynamically = false,
    this.methodOrSetterSelectorId = 0,
    this.getterSelectorId = 0,
  });

  static const none = _ProcedureAttrs();
}

final class _PendingMeta {
  _ProcedureAttrs procedureAttrs = _ProcedureAttrs.none;
  bool isEntryPoint = false;
  bool isStartupInit = false;
  bool isClassId = false;
  bool isRecordClass = false;

  void reset() {
    procedureAttrs = _ProcedureAttrs.none;
    isEntryPoint = false;
    isStartupInit = false;
    isClassId = false;
    isRecordClass = false;
  }
}

final class _ParsedLibrary {
  final String importUri;
  final String prefix;
  final String? libraryName;
  final Map<String, _ParsedClass> classes = {};
  final Map<String, _ParsedMember> topLevelMembers = {};

  _ParsedLibrary({
    required this.importUri,
    required this.prefix,
    this.libraryName,
  });
}

final class _ParsedClass {
  final _ParsedLibrary library;
  final String name;
  final bool isAbstract;
  final bool isEntryPoint;
  final bool isRecordClass;
  final (String, String)? superRef;
  final (String, String)? mixinRef;
  final String? fileUri;
  final List<_ParsedMember> members = [];

  _ParsedClass({
    required this.library,
    required this.name,
    required this.isAbstract,
    required this.isEntryPoint,
    required this.isRecordClass,
    this.superRef,
    this.mixinRef,
    this.fileUri,
  });

  String get allocKey => kernelClassAllocKey(library.importUri, name);
}

enum _MemberKind { field, constructor, factory, method, getter, setter, op }

final class _ParsedMember {
  final _ParsedLibrary library;
  final _ParsedClass? enclosingClass;
  final String name;
  final _MemberKind kind;
  final bool isStatic;
  final bool isAbstract;
  final bool isExternal;
  final bool isStub;
  final bool isEntryPoint;
  final bool isStartupInit;
  final bool hasFieldInitializer;
  final String? fileUri;
  final _ProcedureAttrs attrs;
  final (String, String)? externalReturnClass;
  final int startLine;
  int endLine;

  _ParsedMember({
    required this.library,
    required this.enclosingClass,
    required this.name,
    required this.kind,
    required this.isStatic,
    required this.isAbstract,
    required this.isExternal,
    required this.isStub,
    required this.isEntryPoint,
    required this.isStartupInit,
    required this.hasFieldInitializer,
    required this.fileUri,
    required this.attrs,
    required this.externalReturnClass,
    required this.startLine,
  }) : endLine = startLine;

  String get key =>
      kernelMemberKey(library.importUri, enclosingClass?.name, name);

  bool get isConcrete => !isAbstract && !isStub;

  bool get isInstanceMember =>
      enclosingClass != null &&
      !isStatic &&
      kind != _MemberKind.constructor &&
      kind != _MemberKind.factory;

  bool get isConcreteInstanceMember => isInstanceMember && isConcrete;
}

final class _ParsedProgram {
  String? mainRawRef;
  final List<_ParsedLibrary> libraries = [];
  final Map<String, _ParsedLibrary> byPrefix = {};
  final Map<String, _ParsedLibrary> byUri = {};
  final Map<String, _ParsedLibrary> byLibName = {};
  final List<_ParsedClass> classes = [];
  final List<_ParsedMember> members = [];
  final Map<String, _ParsedMember> memberByKey = {};

  void registerLibrary(_ParsedLibrary lib) {
    libraries.add(lib);
    byPrefix[lib.prefix] = lib;
    byUri[lib.importUri] = lib;
    if (lib.libraryName != null && lib.libraryName!.isNotEmpty) {
      byLibName[lib.libraryName!] = lib;
    }
  }

  void registerClass(_ParsedClass cls) {
    classes.add(cls);
    cls.library.classes[cls.name] = cls;
  }

  void registerMember(_ParsedMember member) {
    members.add(member);
    final existing = memberByKey[member.key];
    if (existing == null || (!existing.isConcrete && member.isConcrete)) {
      memberByKey[member.key] = member;
    }
    final cls = member.enclosingClass;
    if (cls != null) {
      cls.members.add(member);
    } else {
      member.library.topLevelMembers.putIfAbsent(member.name, () => member);
    }
  }
}

final class _StructureParserState {
  final _ParsedProgram program = _ParsedProgram();
  final _ConstantTable constants;
  final _PendingMeta pending = _PendingMeta();
  _ParsedLibrary? currentLib;
  _ParsedClass? currentClass;
  _ParsedMember? currentMember;
  bool inExtensionBlock = false;
  bool inAdditionalExports = false;

  _StructureParserState(this.constants);

  void processLine(String line, int lineIndex) {
    if (line.trim().isEmpty) return;
    if (inAdditionalExports) {
      if (line.trimRight().endsWith(')')) inAdditionalExports = false;
      return;
    }
    final indent = _leadingSpaces(line);
    if (indent <= 1) {
      _handleIndent0(line);
    } else if (indent == 2) {
      _handleIndent2(line, lineIndex);
    } else if (indent == 4) {
      _handleIndent4(line, lineIndex);
    } else if (currentMember != null) {
      currentMember!.endLine = lineIndex;
    }
  }

  void _handleIndent0(String line) {
    final trimmed = line.trim();
    if (trimmed.startsWith('main = ')) {
      final raw = trimmed.substring('main = '.length);
      program.mainRawRef = raw.endsWith(';')
          ? raw.substring(0, raw.length - 1).trim()
          : raw.trim();
      return;
    }
    if (trimmed.startsWith('[@dart2wasm.recordClasses=')) {
      pending.isRecordClass = true;
      return;
    }
    if (trimmed.startsWith('additionalExports = (')) {
      inAdditionalExports = !trimmed.endsWith(')');
      return;
    }
    if (trimmed == '}') {
      _closeLibraryScope();
      return;
    }
    final lib = _tryParseLibraryHeader(trimmed);
    if (lib != null) {
      _closeLibraryScope();
      currentLib = lib;
      program.registerLibrary(lib);
    }
  }

  void _closeLibraryScope() {
    currentMember = null;
    currentClass = null;
    currentLib = null;
    inExtensionBlock = false;
    pending.reset();
  }

  void _handleIndent2(String line, int lineIndex) {
    final lib = currentLib;
    if (lib == null) return;
    final trimmed = line.trim();
    if (trimmed == '}') {
      currentMember = null;
      currentClass = null;
      inExtensionBlock = false;
      pending.reset();
      return;
    }
    if (currentClass != null || inExtensionBlock) return;
    if (_consumeDeclarationMeta(trimmed, isTopLevel: true)) {
      currentMember = null;
      return;
    }
    if (_isSkippableLibraryDirective(trimmed)) {
      currentMember = null;
      pending.reset();
      return;
    }
    if (trimmed.startsWith('extension ') ||
        trimmed.startsWith('extension type ')) {
      currentMember = null;
      pending.reset();
      inExtensionBlock = _netBraces(trimmed) > 0;
      return;
    }
    final parsedClass = _tryParseClassHeader(trimmed, lib, pending);
    if (parsedClass != null) {
      currentMember = null;
      pending.reset();
      program.registerClass(parsedClass);
      if (_netBraces(trimmed) > 0) {
        currentClass = parsedClass;
      }
      return;
    }
    final member = _tryParseMemberHeader(
      trimmed,
      library: lib,
      enclosingClass: null,
      meta: pending,
      lineIndex: lineIndex,
    );
    if (member != null) {
      pending.reset();
      currentMember = member;
      program.registerMember(member);
    }
  }

  void _handleIndent4(String line, int lineIndex) {
    if (inExtensionBlock) return;
    final cls = currentClass;
    if (cls == null) {
      if (currentMember != null) currentMember!.endLine = lineIndex;
      return;
    }
    final trimmed = line.trim();
    if (trimmed == '}') {
      if (currentMember != null) currentMember!.endLine = lineIndex;
      currentMember = null;
      pending.reset();
      return;
    }
    if (_consumeDeclarationMeta(trimmed, isTopLevel: false)) {
      currentMember = null;
      return;
    }
    final member = _tryParseMemberHeader(
      trimmed,
      library: cls.library,
      enclosingClass: cls,
      meta: pending,
      lineIndex: lineIndex,
    );
    if (member != null) {
      pending.reset();
      currentMember = member;
      program.registerMember(member);
    } else if (currentMember != null) {
      currentMember!.endLine = lineIndex;
    }
  }

  bool _consumeDeclarationMeta(String trimmed, {required bool isTopLevel}) {
    if (trimmed.startsWith('[@')) {
      _parseDeclarationMetadataLine(trimmed, pending);
      return true;
    }
    if (!trimmed.startsWith('@')) return false;
    _recordAnnotationPragmas(trimmed, isTopLevel: isTopLevel);
    return true;
  }

  void _recordAnnotationPragmas(String trimmed, {required bool isTopLevel}) {
    for (final cid in _extractConstIds(trimmed)) {
      if (constants.isEntryPointPragma(cid)) pending.isEntryPoint = true;
      if (constants.isStartupInitPragma(cid)) pending.isStartupInit = true;
      if (isTopLevel && constants.isClassIdPragma(cid)) {
        pending.isClassId = true;
      }
    }
  }
}

_ParsedProgram _parseProgramStructure(
  List<String> lines,
  int endIndex,
  _ConstantTable constants,
) {
  final state = _StructureParserState(constants);
  for (var i = 0; i < endIndex; i++) {
    state.processLine(lines[i], i);
  }
  return state.program;
}

final RegExp _libraryHeaderRe = RegExp(
  r'library(?:\s+([a-zA-Z0-9_.$]+))?\s+from\s+"([^"]+)"\s+as\s+([a-zA-Z0-9_$]+)\s*\{$',
);

_ParsedLibrary? _tryParseLibraryHeader(String trimmed) {
  final match = _libraryHeaderRe.firstMatch(trimmed);
  if (match == null) return null;
  return _ParsedLibrary(
    libraryName: match.group(1),
    importUri: match.group(2)!,
    prefix: match.group(3)!,
  );
}

bool _isSkippableLibraryDirective(String trimmed) =>
    trimmed.startsWith('import ') ||
    trimmed.startsWith('export ') ||
    trimmed.startsWith('part ') ||
    trimmed.startsWith('typedef ');

final RegExp _classHeaderRe = RegExp(
  r'^(?:(?:abstract|sealed|base|interface|final|mixin)\s+)*class\s+([a-zA-Z0-9_$&]+)',
);
final RegExp _extendsRe = RegExp(
  r'\bextends\s+([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)',
);
final RegExp _mixinSuperRe = RegExp(
  r'^\s*=\s*([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)',
);
final RegExp _mixinWithRe = RegExp(
  r'^\s+with\s+([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)',
);
final RegExp _fromLineCommentRe = RegExp(r'//\s*from\s+(\S+)');
final RegExp _fromBlockCommentRe = RegExp(r'/\*\s*from\s+(\S+)\s*\*/');

_ParsedClass? _tryParseClassHeader(
  String trimmed,
  _ParsedLibrary lib,
  _PendingMeta meta,
) {
  final match = _classHeaderRe.firstMatch(trimmed);
  if (match == null) return null;
  final name = match.group(1)!;
  final isAbstract =
      trimmed.startsWith('abstract ') || trimmed.startsWith('sealed ');
  final fileUri = _fromLineCommentRe.firstMatch(trimmed)?.group(1);

  final afterName = trimmed.substring(match.end);
  final afterTypeParams = afterName.startsWith('<')
      ? _skipBalancedAnglePrefix(afterName)
      : afterName;

  final (superRef, mixinRef) = _parseClassSuperAndMixin(afterTypeParams);

  return _ParsedClass(
    library: lib,
    name: name,
    isAbstract: isAbstract,
    isEntryPoint: meta.isEntryPoint || meta.isClassId,
    isRecordClass: meta.isRecordClass,
    superRef: superRef,
    mixinRef: mixinRef,
    fileUri: fileUri,
  );
}

((String, String)?, (String, String)?) _parseClassSuperAndMixin(
  String afterTypeParams,
) {
  final superMatch = _mixinSuperRe.firstMatch(afterTypeParams);
  if (superMatch != null) {
    final superRef = (superMatch.group(1)!, superMatch.group(2)!);
    final rest = afterTypeParams.substring(superMatch.end);
    final afterSuperArgs = rest.startsWith('<')
        ? _skipBalancedAnglePrefix(rest)
        : rest;
    final withMatch = _mixinWithRe.firstMatch(afterSuperArgs);
    final mixinRef = withMatch == null
        ? null
        : (withMatch.group(1)!, withMatch.group(2)!);
    return (superRef, mixinRef);
  }
  final extMatch = _extendsRe.firstMatch(afterTypeParams);
  if (extMatch != null) {
    return ((extMatch.group(1)!, extMatch.group(2)!), null);
  }
  return (null, null);
}

void _parseDeclarationMetadataLine(String trimmed, _PendingMeta pending) {
  if (trimmed.startsWith('[@dart2wasm.recordClasses=')) {
    pending.isRecordClass = true;
    return;
  }
  const tag = '[@vm.procedure-attributes.metadata=';
  if (!trimmed.startsWith(tag) || !trimmed.endsWith(']')) return;
  final body = trimmed.substring(tag.length, trimmed.length - 1);
  var methodDyn = true;
  var getterDyn = true;
  var methodSel = 0;
  var getterSel = 0;

  for (final part in body.split(',')) {
    if (part == 'methodOrSetterCalledDynamically:false') {
      methodDyn = false;
    } else if (part == 'getterCalledDynamically:false') {
      getterDyn = false;
    } else if (part.startsWith('methodOrSetterSelectorId:')) {
      methodSel = int.tryParse(part.substring(25)) ?? 0;
    } else if (part.startsWith('getterSelectorId:')) {
      getterSel = int.tryParse(part.substring(17)) ?? 0;
    }
  }
  pending.procedureAttrs = _ProcedureAttrs(
    methodOrSetterCalledDynamically: methodDyn,
    getterCalledDynamically: getterDyn,
    methodOrSetterSelectorId: methodSel,
    getterSelectorId: getterSel,
  );
}

const Set<String> _memberModifiers = {
  'external',
  'static',
  'abstract',
  'forwarding-stub',
  'forwarding-semi-stub',
  'extension-member',
  'extension-type-member',
  'synthetic',
  'const',
  'erroneous',
  'external-effect',
  'no-such-method-forwarder',
  'member-signature',
  'mixin-stub',
  'mixin-super-stub',
  'representation-field',
  'enum-element',
  'late',
  'covariant-by-declaration',
  'covariant-by-class',
  'final',
  '[setter]',
};

final RegExp _returnTypeClassRe = RegExp(
  r'→\s*([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)',
);

final class _ParsedModifiers {
  final int nextCursor;
  final bool isStatic;
  final bool isAbstract;
  final bool isExternal;
  final bool isStub;

  const _ParsedModifiers({
    required this.nextCursor,
    required this.isStatic,
    required this.isAbstract,
    required this.isExternal,
    required this.isStub,
  });
}

_ParsedModifiers _scanMemberModifiers(String trimmed) {
  var cursor = 0;
  var isStatic = false;
  var isAbstract = false;
  var isExternal = false;
  var isStub = false;

  while (cursor < trimmed.length) {
    final token = _readWord(trimmed, cursor);
    if (token == null || !_memberModifiers.contains(token.$1)) break;
    switch (token.$1) {
      case 'static':
        isStatic = true;
      case 'abstract':
        isAbstract = true;
      case 'external':
        isExternal = true;
      case 'member-signature' || 'mixin-stub':
        isStub = true;
    }
    cursor = _skipSpaces(trimmed, token.$2);
  }
  return _ParsedModifiers(
    nextCursor: cursor,
    isStatic: isStatic,
    isAbstract: isAbstract,
    isExternal: isExternal,
    isStub: isStub,
  );
}

_ParsedMember? _tryParseMemberHeader(
  String trimmed, {
  required _ParsedLibrary library,
  required _ParsedClass? enclosingClass,
  required _PendingMeta meta,
  required int lineIndex,
}) {
  final mods = _scanMemberModifiers(trimmed);
  final kindToken = _readWord(trimmed, mods.nextCursor);
  if (kindToken == null) return null;
  final kind = _parseMemberKind(kindToken.$1);
  if (kind == null) return null;

  final rest = trimmed.substring(kindToken.$2).trimLeft();
  final name = _extractMemberName(rest, kind);
  if (name == null || name.isEmpty) return null;

  final fileUri =
      _fromBlockCommentRe.firstMatch(trimmed)?.group(1) ??
      enclosingClass?.fileUri;
  final hasFieldInit =
      kind == _MemberKind.field && _findTopLevelChar(rest, 0x3D) != -1;
  final extRet = mods.isExternal ? _extractReturnClass(trimmed) : null;

  return _ParsedMember(
    library: library,
    enclosingClass: enclosingClass,
    name: name,
    kind: kind,
    isStatic: mods.isStatic || enclosingClass == null,
    isAbstract: mods.isAbstract,
    isExternal: mods.isExternal,
    isStub: mods.isStub,
    isEntryPoint: meta.isEntryPoint,
    isStartupInit: meta.isStartupInit,
    hasFieldInitializer: hasFieldInit,
    fileUri: fileUri,
    attrs: meta.procedureAttrs,
    externalReturnClass: extRet,
    startLine: lineIndex,
  );
}

_MemberKind? _parseMemberKind(String word) => switch (word) {
  'field' => _MemberKind.field,
  'constructor' => _MemberKind.constructor,
  'factory' => _MemberKind.factory,
  'method' => _MemberKind.method,
  'get' => _MemberKind.getter,
  'set' => _MemberKind.setter,
  'operator' => _MemberKind.op,
  _ => null,
};

String? _extractMemberName(String rest, _MemberKind kind) {
  final afterComments = _stripLeadingBlockComments(rest);
  if (kind == _MemberKind.field) {
    return _extractFieldName(afterComments);
  }
  if (kind == _MemberKind.op) {
    final paren = afterComments.indexOf('(');
    if (paren <= 0) return null;
    return afterComments.substring(0, paren).trim();
  }
  final end = _findCallableNameEnd(afterComments);
  if (end <= 0) return null;
  final raw = afterComments.substring(0, end).trim();
  return _normalizeMemberToken(
    raw,
    isCtor: kind == _MemberKind.constructor || kind == _MemberKind.factory,
    isSet: kind == _MemberKind.setter,
  );
}

String? _extractFieldName(String text) {
  final eqIdx = _findTopLevelChar(text, 0x3D); // '='
  final semiIdx = _findTopLevelChar(text, 0x3B); // ';'
  final commentIdx = text.indexOf('/*');
  var stop = text.length;
  if (eqIdx != -1 && eqIdx < stop) stop = eqIdx;
  if (semiIdx != -1 && semiIdx < stop) stop = semiIdx;
  if (commentIdx != -1 && commentIdx < stop) stop = commentIdx;

  final prefix = text.substring(0, stop).trimRight();
  if (prefix.isEmpty) return null;
  final lastSpace = prefix.lastIndexOf(' ');
  final raw = lastSpace == -1 ? prefix : prefix.substring(lastSpace + 1);
  return _normalizeMemberToken(raw, isCtor: false, isSet: false);
}

int _findCallableNameEnd(String text) {
  for (var i = 0; i < text.length; i++) {
    final c = text.codeUnitAt(i);
    if (c == 0x28 || c == 0x3C || c == 0x20 || c == 0x2192) {
      return i;
    }
  }
  return text.length;
}

String _normalizeMemberToken(
  String raw, {
  required bool isCtor,
  required bool isSet,
}) {
  var name = raw;
  final sep = name.lastIndexOf('::');
  if (sep != -1) {
    name = name.substring(sep + 2);
  }
  if (isCtor && (name == '•' || name.isEmpty)) return 'new';
  if (isSet && !name.endsWith('=')) return '$name=';
  return name;
}

(String, String)? _extractReturnClass(String line) {
  final match = _returnTypeClassRe.firstMatch(line);
  if (match == null) return null;
  return (match.group(1)!, match.group(2)!);
}

// ---------------------------------------------------------------------------
// Pass 2: Graph construction, vtable AND-OR wiring, and body edge extraction
// ---------------------------------------------------------------------------

final class _BuiltGraph {
  final RetainerGraph graph;
  final Map<int, String> memberFileUris;
  final int concreteMemberCount;
  final int entryPointCount;
  final String? mainMemberKey;

  const _BuiltGraph({
    required this.graph,
    required this.memberFileUris,
    required this.concreteMemberCount,
    required this.entryPointCount,
    required this.mainMemberKey,
  });
}

final class _GraphWiringContext {
  final _ParsedProgram program;
  final _ConstantTable constants;
  final RetainerGraphBuilder builder = RetainerGraphBuilder();
  final Map<int, String> memberFileUris = {};
  final Map<String, int> memberNodeIds = {};
  final Map<String, int> classAllocIds = {};
  final Map<int, int> methodSelectorIds = {};
  final Map<int, int> getterSelectorIds = {};
  final Map<String, int> dynMethodSelectorIds = {};
  final Map<String, int> dynGetterSelectorIds = {};
  final Map<String, int> devirtSelectorIds = {};
  final Map<String, List<_ParsedClass>> inheritingConcrete = {};
  final Map<String, int> allocConeIds = {};
  final Set<int> classesWithAllocEdge = {};
  final Map<String, _ParsedMember> interfaceIndex = {};
  late final int rootId;
  int concreteMemberCount = 0;
  int entryPointCount = 0;
  String? mainMemberKey;

  _GraphWiringContext(this.program, this.constants) {
    rootId = builder.addNode(kind: RetainerNodeKind.root, key: programRootKey);
  }

  int internMember(_ParsedMember member) {
    final existing = memberNodeIds[member.key];
    if (existing != null) return existing;
    final id = builder.addNode(
      kind: RetainerNodeKind.member,
      key: member.key,
      libraryUri: member.library.importUri,
      className: member.enclosingClass?.name,
      memberName: member.name,
    );
    memberNodeIds[member.key] = id;
    concreteMemberCount++;
    if (member.fileUri != null) {
      memberFileUris[id] = member.fileUri!;
    }
    return id;
  }

  int internClassAlloc(_ParsedClass cls) {
    final key = cls.allocKey;
    final existing = classAllocIds[key];
    if (existing != null) return existing;
    final id = builder.addNode(
      kind: RetainerNodeKind.classAlloc,
      key: key,
      libraryUri: cls.library.importUri,
      className: cls.name,
    );
    classAllocIds[key] = id;
    return id;
  }

  int internTableSelector(
    int selectorId, {
    required bool isGetter,
    required _ParsedMember exemplar,
  }) {
    final map = isGetter ? getterSelectorIds : methodSelectorIds;
    final existing = map[selectorId];
    if (existing != null) return existing;
    final label = isGetter ? 'get:${exemplar.name}' : '.${exemplar.name}';
    final id = builder.addNode(
      kind: RetainerNodeKind.selector,
      key: kernelSelectorKey(selectorId, isGetter: isGetter),
      memberName: label,
    );
    map[selectorId] = id;
    return id;
  }

  int internDynamicSelector(String name, {required bool isGetter}) {
    final map = isGetter ? dynGetterSelectorIds : dynMethodSelectorIds;
    final existing = map[name];
    if (existing != null) return existing;
    final id = builder.addNode(
      kind: RetainerNodeKind.selector,
      key: kernelDynamicSelectorKey(name, isGetter: isGetter),
      memberName: isGetter ? 'dyn:get:$name' : 'dyn:.$name',
    );
    map[name] = id;
    return id;
  }

  int internDevirtSelector(_ParsedMember target) {
    final existing = devirtSelectorIds[target.key];
    if (existing != null) return existing;
    final cls = target.enclosingClass!;
    final selId = builder.addNode(
      kind: RetainerNodeKind.selector,
      key: kernelDevirtSelectorKey(
        target.library.importUri,
        cls.name,
        target.name,
      ),
      libraryUri: target.library.importUri,
      className: cls.name,
      memberName: '${cls.name}.${target.name}',
    );
    devirtSelectorIds[target.key] = selId;
    final allocId = allocNodeForMember(target);
    final targetId = internMember(target);
    if (allocId != null) {
      builder.addDispatchAndGate(
        classAllocId: allocId,
        selectorId: selId,
        targetMemberId: targetId,
      );
    } else {
      builder.addEdge(
        from: selId,
        to: targetId,
        kind: RetainerEdgeKind.dispatchTarget,
        isCrossPackage: false,
      );
    }
    return selId;
  }

  /// Returns either the single concrete class's `Alloc(C)` ID or a shared
  /// OR-cone node aggregating all concrete classes inheriting [target].
  int? allocNodeForMember(_ParsedMember target) {
    final concrete = inheritingConcrete[target.key];
    if (concrete == null || concrete.isEmpty) {
      final cls = target.enclosingClass;
      if (cls == null || cls.isAbstract) return null;
      return internClassAlloc(cls);
    }
    if (concrete.length == 1) {
      return internClassAlloc(concrete.first);
    }
    final existing = allocConeIds[target.key];
    if (existing != null) return existing;
    final cls = target.enclosingClass!;
    final coneId = builder.addNode(
      kind: RetainerNodeKind.classAlloc,
      key: 'alloc_cone::${target.key}',
      libraryUri: cls.library.importUri,
      className: cls.name,
    );
    allocConeIds[target.key] = coneId;
    for (final sub in concrete) {
      builder.addEdge(
        from: internClassAlloc(sub),
        to: coneId,
        kind: RetainerEdgeKind.dispatchTarget,
        isCrossPackage: false,
      );
    }
    return coneId;
  }

  void addAllocationEdge(int fromId, _ParsedClass cls, RetainerEdgeKind kind) {
    final allocId = internClassAlloc(cls);
    builder.addEdge(from: fromId, to: allocId, kind: kind);
    classesWithAllocEdge.add(allocId);
  }
}

_BuiltGraph _buildRetainerGraph(
  List<String> lines,
  _ParsedProgram program,
  _ConstantTable constants,
) {
  final ctx = _GraphWiringContext(program, constants);
  _registerNodesAndEntryPoints(ctx);
  _wireClassHierarchiesAndVtables(ctx);
  _extractAllMemberBodies(lines, ctx);
  _wireIntrinsicRuntimeAllocations(ctx);

  return _BuiltGraph(
    graph: ctx.builder.build(),
    memberFileUris: ctx.memberFileUris,
    concreteMemberCount: ctx.concreteMemberCount,
    entryPointCount: ctx.entryPointCount,
    mainMemberKey: ctx.mainMemberKey,
  );
}

void _registerNodesAndEntryPoints(_GraphWiringContext ctx) {
  for (final member in ctx.program.members) {
    ctx.interfaceIndex.putIfAbsent(_interfaceLookupKey(member), () => member);
    if (!member.isConcrete) continue;
    final id = ctx.internMember(member);
    if (member.isEntryPoint || member.isStartupInit) {
      ctx.builder.addEdge(
        from: ctx.rootId,
        to: id,
        kind: RetainerEdgeKind.entryPoint,
        isCrossPackage: false,
      );
      ctx.entryPointCount++;
    }
  }
  _registerEntryPointClasses(ctx);
  _registerMainEntryPoint(ctx);
}

void _registerEntryPointClasses(_GraphWiringContext ctx) {
  for (final cls in ctx.program.classes) {
    if ((!cls.isAbstract && (cls.isEntryPoint || cls.isRecordClass)) ||
        (cls.isEntryPoint && cls.library.importUri.startsWith('dart:'))) {
      ctx.addAllocationEdge(ctx.rootId, cls, RetainerEdgeKind.entryPoint);
      ctx.entryPointCount++;
    }
  }
}

void _registerMainEntryPoint(_GraphWiringContext ctx) {
  final mainRef = ctx.program.mainRawRef;
  if (mainRef == null) return;
  final mainMember = _resolvePrefixedMember(ctx.program, mainRef);
  if (mainMember == null) return;
  ctx.mainMemberKey = mainMember.key;
  ctx.builder.addEdge(
    from: ctx.rootId,
    to: ctx.internMember(mainMember),
    kind: RetainerEdgeKind.entryPoint,
    isCrossPackage: false,
  );
  ctx.entryPointCount++;
}

String _interfaceLookupKey(_ParsedMember member) {
  final cls = member.enclosingClass;
  final slot = member.kind == _MemberKind.setter ? 'set' : 'get_or_method';
  return '${member.library.prefix}::${cls?.name ?? ''}::${member.name}::$slot';
}

void _wireClassHierarchiesAndVtables(_GraphWiringContext ctx) {
  for (final cls in ctx.program.classes) {
    _wireInstanceFieldInitializers(ctx, cls);
    if (cls.isAbstract) continue;
    final vtable = _computeConcreteVtable(ctx.program, cls);
    for (final member in vtable.values) {
      (ctx.inheritingConcrete[member.key] ??= []).add(cls);
    }
  }

  for (final member in ctx.program.members) {
    if (!member.isConcreteInstanceMember) continue;
    final allocId = ctx.allocNodeForMember(member);
    if (allocId == null) continue;
    _wireMemberSelectors(ctx, member, allocId);
  }
}

Map<String, _ParsedMember> _computeConcreteVtable(
  _ParsedProgram program,
  _ParsedClass startClass,
) {
  final vtable = <String, _ParsedMember>{};
  final visited = <_ParsedClass>{};
  _collectVtableRecursive(program, startClass, vtable, visited);
  return vtable;
}

void _collectVtableRecursive(
  _ParsedProgram program,
  _ParsedClass cls,
  Map<String, _ParsedMember> vtable,
  Set<_ParsedClass> visited,
) {
  if (!visited.add(cls)) return;
  for (final member in cls.members) {
    if (!member.isConcreteInstanceMember) continue;
    final slot = member.kind == _MemberKind.setter
        ? 'set:${member.name}'
        : 'm:${member.name}';
    vtable.putIfAbsent(slot, () => member);
  }
  final mixinCls = _resolveOptionalClassRef(program, cls.mixinRef);
  if (mixinCls != null) {
    _collectVtableRecursive(program, mixinCls, vtable, visited);
  }
  final superCls = _resolveOptionalClassRef(program, cls.superRef);
  if (superCls != null) {
    _collectVtableRecursive(program, superCls, vtable, visited);
  }
}

_ParsedClass? _resolveOptionalClassRef(
  _ParsedProgram program,
  (String, String)? ref,
) => ref == null ? null : _resolveClassRef(program, ref.$1, ref.$2);

void _wireInstanceFieldInitializers(_GraphWiringContext ctx, _ParsedClass cls) {
  final initFields = [
    for (final m in cls.members)
      if (m.kind == _MemberKind.field && !m.isStatic && m.hasFieldInitializer)
        m,
  ];
  if (initFields.isEmpty) return;

  for (final ctor in cls.members) {
    if (ctor.kind != _MemberKind.constructor || !ctor.isConcrete) continue;
    final ctorId = ctx.internMember(ctor);
    for (final field in initFields) {
      ctx.builder.addEdge(
        from: ctorId,
        to: ctx.internMember(field),
        kind: RetainerEdgeKind.fieldInit,
      );
    }
  }
}

void _wireMemberSelectors(
  _GraphWiringContext ctx,
  _ParsedMember member,
  int allocId,
) {
  final memberId = ctx.internMember(member);
  final attrs = member.attrs;
  if (attrs.methodOrSetterSelectorId > 0) {
    final selId = ctx.internTableSelector(
      attrs.methodOrSetterSelectorId,
      isGetter: false,
      exemplar: member,
    );
    ctx.builder.addDispatchAndGate(
      classAllocId: allocId,
      selectorId: selId,
      targetMemberId: memberId,
    );
  }
  if (attrs.getterSelectorId > 0) {
    final selId = ctx.internTableSelector(
      attrs.getterSelectorId,
      isGetter: true,
      exemplar: member,
    );
    ctx.builder.addDispatchAndGate(
      classAllocId: allocId,
      selectorId: selId,
      targetMemberId: memberId,
    );
  }
  if (attrs.methodOrSetterCalledDynamically &&
      member.kind != _MemberKind.getter) {
    final dynSel = ctx.internDynamicSelector(member.name, isGetter: false);
    ctx.builder.addDispatchAndGate(
      classAllocId: allocId,
      selectorId: dynSel,
      targetMemberId: memberId,
    );
  }
  if (attrs.getterCalledDynamically && member.kind != _MemberKind.setter) {
    final dynSel = ctx.internDynamicSelector(member.name, isGetter: true);
    ctx.builder.addDispatchAndGate(
      classAllocId: allocId,
      selectorId: dynSel,
      targetMemberId: memberId,
    );
  }
}

void _wireIntrinsicRuntimeAllocations(_GraphWiringContext ctx) {
  for (final cls in ctx.program.classes) {
    if (cls.isAbstract || !cls.library.importUri.startsWith('dart:')) continue;
    final allocId = ctx.classAllocIds[cls.allocKey];
    if (allocId == null || ctx.classesWithAllocEdge.contains(allocId)) continue;
    ctx.addAllocationEdge(ctx.rootId, cls, RetainerEdgeKind.entryPoint);
  }
}

// ---------------------------------------------------------------------------
// Pass 2B: Member body scanning
// ---------------------------------------------------------------------------

void _extractAllMemberBodies(List<String> lines, _GraphWiringContext ctx) {
  for (final member in ctx.program.members) {
    if (!member.isConcrete) continue;
    _extractSingleMemberBody(lines, member, ctx);
  }
}

void _extractSingleMemberBody(
  List<String> lines,
  _ParsedMember member,
  _GraphWiringContext ctx,
) {
  final fromId = ctx.internMember(member);
  _emitExternalReturnAlloc(member, fromId, ctx);
  _scanMemberHeaderLine(lines[member.startLine], member, fromId, ctx);
  _scanMemberBodyLines(lines, member, fromId, ctx);
}

void _emitExternalReturnAlloc(
  _ParsedMember member,
  int fromId,
  _GraphWiringContext ctx,
) {
  if (!member.isExternal) return;
  final retCls = _resolveOptionalClassRef(
    ctx.program,
    member.externalReturnClass,
  );
  if (retCls != null && !retCls.isAbstract) {
    ctx.addAllocationEdge(fromId, retCls, RetainerEdgeKind.allocation);
  }
}

void _scanMemberHeaderLine(
  String headerLine,
  _ParsedMember member,
  int fromId,
  _GraphWiringContext ctx,
) {
  if (member.kind == _MemberKind.field) {
    _scanFieldHeaderInitializer(headerLine, member, fromId, ctx);
    return;
  }
  _scanDefaultParameters(headerLine, member, fromId, ctx);
  final arrowIdx = headerLine.indexOf('→');
  if (arrowIdx == -1) return;
  final afterArrow = headerLine.substring(arrowIdx + 1);
  final bodyIdx = afterArrow.indexOf('{');
  if (bodyIdx == -1 || afterArrow.trimRight().endsWith('{')) return;
  _scanCodeLine(
    afterArrow.substring(bodyIdx),
    member,
    fromId,
    ctx,
    inPlatformBranch: false,
    defaultEdgeKind: RetainerEdgeKind.directCall,
  );
}

void _scanMemberBodyLines(
  List<String> lines,
  _ParsedMember member,
  int fromId,
  _GraphWiringContext ctx,
) {
  var braceDepth = 0;
  int? platformDepth;
  final defaultKind = member.kind == _MemberKind.field
      ? RetainerEdgeKind.fieldInit
      : RetainerEdgeKind.directCall;

  for (var i = member.startLine + 1; i <= member.endLine; i++) {
    final line = lines[i];
    final outerDepth = braceDepth;
    final stripped = _stripStringsCommentsAndMetadata(line);
    final net = _netBraces(stripped.cleanCode);
    final isPlatformHeader = _isPlatformBranchHeader(stripped.cleanCode, line);
    _scanStrippedLine(
      stripped,
      line,
      member,
      fromId,
      ctx,
      inPlatformBranch: platformDepth != null || isPlatformHeader,
      defaultEdgeKind: defaultKind,
    );
    braceDepth = outerDepth + net;
    if (isPlatformHeader && platformDepth == null && net > 0) {
      platformDepth = outerDepth + 1;
    } else if (platformDepth != null && braceDepth < platformDepth) {
      platformDepth = null;
    }
  }
}

void _scanFieldHeaderInitializer(
  String line,
  _ParsedMember member,
  int fromId,
  _GraphWiringContext ctx,
) {
  final eqIdx = _findTopLevelChar(line, 0x3D);
  if (eqIdx == -1) return;
  _scanCodeLine(
    line.substring(eqIdx + 1),
    member,
    fromId,
    ctx,
    inPlatformBranch: false,
    defaultEdgeKind: RetainerEdgeKind.fieldInit,
  );
}

void _scanDefaultParameters(
  String headerLine,
  _ParsedMember member,
  int fromId,
  _GraphWiringContext ctx,
) {
  final open = headerLine.indexOf('(');
  if (open == -1) return;
  final arrow = headerLine.indexOf('→', open);
  final close = arrow == -1
      ? headerLine.lastIndexOf(')')
      : headerLine.lastIndexOf(')', arrow);
  if (close <= open + 1) return;
  final params = headerLine.substring(open + 1, close);
  if (!params.contains('=')) return;
  _scanCodeLine(
    params,
    member,
    fromId,
    ctx,
    inPlatformBranch: false,
    defaultEdgeKind: RetainerEdgeKind.defaultParam,
  );
}

bool _isPlatformBranchHeader(String cleanCode, String rawLine) {
  if (cleanCode.contains('TargetPlatform') &&
      (cleanCode.contains('switch(') ||
          cleanCode.contains('if(') ||
          cleanCode.contains('=='))) {
    return true;
  }
  return cleanCode.contains('switch(') &&
      rawLine.contains('isExplicitlyExhaustive') &&
      rawLine.contains('TargetPlatform');
}

void _scanCodeLine(
  String rawLine,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx, {
  required bool inPlatformBranch,
  required RetainerEdgeKind defaultEdgeKind,
}) {
  if (rawLine.contains('[@vm.unreachable.metadata=')) return;
  final stripped = _stripStringsCommentsAndMetadata(rawLine);
  _scanStrippedLine(
    stripped,
    rawLine,
    caller,
    fromId,
    ctx,
    inPlatformBranch: inPlatformBranch,
    defaultEdgeKind: defaultEdgeKind,
  );
}

void _scanStrippedLine(
  _StrippedLine stripped,
  String rawLine,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx, {
  required bool inPlatformBranch,
  required RetainerEdgeKind defaultEdgeKind,
}) {
  if (rawLine.contains('[@vm.unreachable.metadata=')) return;
  final code = stripped.cleanCode;
  final devirtNameCounts = stripped.directCallPayloads.isEmpty
      ? <String, int>{}
      : _emitDirectCallMetadataEdges(
          stripped.directCallPayloads,
          caller,
          fromId,
          ctx,
          accessNames: _collectLineAccessNames(code),
          inPlatformBranch: inPlatformBranch,
        );

  final edgeKind = inPlatformBranch
      ? RetainerEdgeKind.platformBranch
      : defaultEdgeKind;

  _emitAllocationEdges(code, fromId, ctx, edgeKind);
  _emitInitAndSuperEdges(code, caller, fromId, ctx, edgeKind);
  _emitConstantEdges(code, fromId, ctx, edgeKind);
  _emitInstanceSelectorEdges(
    code,
    caller,
    fromId,
    ctx,
    devirtNameCounts,
    inPlatformBranch: inPlatformBranch,
  );
  _emitDynamicSelectorEdges(
    code,
    fromId,
    ctx,
    devirtNameCounts,
    inPlatformBranch: inPlatformBranch,
  );
  _emitStaticClassEdges(code, fromId, ctx, edgeKind);
  _emitTopLevelEdges(code, fromId, ctx, edgeKind);
}

final class _StrippedLine {
  final String cleanCode;
  final List<String> directCallPayloads;

  const _StrippedLine(this.cleanCode, this.directCallPayloads);
}

_StrippedLine _stripStringsCommentsAndMetadata(String line) {
  final buf = StringBuffer();
  final directCalls = <String>[];
  var i = 0;

  while (i < line.length) {
    final next = _tryConsumeSpecialSpan(line, i, directCalls);
    if (next != -1) {
      i = next;
      buf.write(' ');
      continue;
    }
    buf.writeCharCode(line.codeUnitAt(i));
    i++;
  }
  return _StrippedLine(buf.toString(), directCalls);
}

int _tryConsumeSpecialSpan(String line, int i, List<String> directCalls) {
  final c = line.codeUnitAt(i);
  if (c == 0x22) return _skipQuotedLiteral(line, i, 0x22);
  final afterComment = _trySkipBlockComment(line, i);
  if (afterComment != -1) return afterComment;
  if (c == 0x5B && i + 1 < line.length && line.codeUnitAt(i + 1) == 0x40) {
    return _consumeMetadataSpan(line, i, directCalls);
  }
  return -1;
}

int _trySkipBlockComment(String line, int i) {
  if (line.codeUnitAt(i) != 0x2F ||
      i + 1 >= line.length ||
      line.codeUnitAt(i + 1) != 0x2A) {
    return -1;
  }
  final end = line.indexOf('*/', i + 2);
  return end == -1 ? line.length : end + 2;
}

int _consumeMetadataSpan(String line, int start, List<String> directCalls) {
  final end = _findBalancedBracketEnd(line, start);
  if (end == -1) return line.length;
  if (end > start + 2) {
    final meta = line.substring(start + 2, end);
    const dcTag = 'vm.direct-call.metadata=';
    if (meta.startsWith(dcTag)) {
      directCalls.add(meta.substring(dcTag.length));
    }
  }
  return end + 1;
}

int _skipQuotedLiteral(String line, int startQuote, int quoteCodeUnit) {
  var i = startQuote + 1;
  while (i < line.length) {
    final c = line.codeUnitAt(i);
    if (c == 0x5C) {
      i += 2;
      continue;
    }
    if (c == quoteCodeUnit) return i + 1;
    i++;
  }
  return line.length;
}

int _findBalancedBracketEnd(String line, int openIndex) {
  var depth = 0;
  var i = openIndex;
  while (i < line.length) {
    final c = line.codeUnitAt(i);
    if (c == 0x22 || c == 0x27) {
      i = _skipQuotedLiteral(line, i, c);
      continue;
    }
    if (c == 0x5B) {
      depth++;
    } else if (c == 0x5D) {
      depth--;
      if (depth == 0) return i;
    }
    i++;
  }
  return -1;
}

({Set<String> reads, Set<String> writes}) _collectLineAccessNames(String code) {
  final reads = <String>{};
  final writes = <String>{};
  for (final m in _instanceAccessRe.allMatches(code)) {
    final name = _normalizeMemberToken(
      m.group(3)!,
      isCtor: false,
      isSet: false,
    );
    if (_isFollowedByAssignment(code, m.end)) {
      writes.add(name);
    } else {
      reads.add(name);
    }
  }
  for (final m in _dynAccessRe.allMatches(code)) {
    reads.add(m.group(1)!);
  }
  for (final m in _dynSetRe.allMatches(code)) {
    writes.add(m.group(1)!);
  }
  return (reads: reads, writes: writes);
}

Map<String, int> _emitDirectCallMetadataEdges(
  List<String> payloads,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx, {
  required ({Set<String> reads, Set<String> writes}) accessNames,
  required bool inPlatformBranch,
}) {
  final counts = <String, int>{};
  for (final rawPayload in payloads) {
    _emitSingleDirectCall(
      rawPayload,
      caller,
      fromId,
      ctx,
      accessNames: accessNames,
      inPlatformBranch: inPlatformBranch,
      counts: counts,
    );
  }
  return counts;
}

void _emitSingleDirectCall(
  String rawPayload,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx, {
  required ({Set<String> reads, Set<String> writes}) accessNames,
  required bool inPlatformBranch,
  required Map<String, int> counts,
}) {
  final parsed = _parseDirectCallPayload(rawPayload);
  if (parsed == null) return;

  final bareName = _extractBareMemberName(parsed.memberRef);
  final hasWrite =
      !parsed.isClosure &&
      bareName != null &&
      accessNames.writes.contains(bareName);
  final hasRead =
      parsed.isClosure ||
      bareName == null ||
      accessNames.reads.contains(bareName) ||
      !hasWrite;

  _ParsedMember? readTarget;
  if (hasRead) {
    readTarget = _resolveDirectCallTarget(
      ctx.program,
      parsed.memberRef,
      preferSetter: false,
    );
    if (readTarget != null) {
      _wireResolvedDirectCall(
        caller,
        fromId,
        readTarget,
        ctx,
        isClosure: parsed.isClosure,
        inPlatformBranch: inPlatformBranch,
        counts: counts,
      );
    }
  }

  if (hasWrite) {
    final setterTarget = _resolveDirectCallTarget(
      ctx.program,
      parsed.memberRef,
      preferSetter: true,
    );
    if (setterTarget != null && setterTarget != readTarget) {
      _wireResolvedDirectCall(
        caller,
        fromId,
        setterTarget,
        ctx,
        isClosure: false,
        inPlatformBranch: inPlatformBranch,
        counts: counts,
      );
    }
  }
}

({String memberRef, bool isClosure})? _parseDirectCallPayload(String raw) {
  final payload = raw.endsWith('??') ? raw.substring(0, raw.length - 2) : raw;
  if (!payload.startsWith('closure ')) {
    return (memberRef: payload, isClosure: false);
  }
  final inIdx = payload.indexOf(' in ');
  if (inIdx == -1) return null;
  return (memberRef: payload.substring(inIdx + 4), isClosure: true);
}

String? _extractBareMemberName(String memberRef) {
  final sep = memberRef.indexOf('::');
  if (sep == -1) return null;
  final tail = memberRef.substring(sep + 2);
  final dot = tail.indexOf('.');
  return dot == -1 ? tail : tail.substring(dot + 1);
}

void _wireResolvedDirectCall(
  _ParsedMember caller,
  int fromId,
  _ParsedMember target,
  _GraphWiringContext ctx, {
  required bool isClosure,
  required bool inPlatformBranch,
  required Map<String, int> counts,
}) {
  if (!target.isConcrete) return;
  counts[target.name] = (counts[target.name] ?? 0) + 1;
  if (isClosure ||
      !target.isConcreteInstanceMember ||
      _isSameClass(caller, target)) {
    ctx.builder.addEdge(
      from: fromId,
      to: ctx.internMember(target),
      kind: _directEdgeKind(target, inPlatformBranch: inPlatformBranch),
    );
    return;
  }
  final selId = ctx.internDevirtSelector(target);
  ctx.builder.addEdge(
    from: fromId,
    to: selId,
    kind: inPlatformBranch
        ? RetainerEdgeKind.platformBranch
        : RetainerEdgeKind.selectorCall,
  );
}

RetainerEdgeKind _directEdgeKind(
  _ParsedMember target, {
  required bool inPlatformBranch,
}) {
  if (inPlatformBranch) return RetainerEdgeKind.platformBranch;
  if (target.kind == _MemberKind.field && target.isStatic) {
    return RetainerEdgeKind.fieldInit;
  }
  return RetainerEdgeKind.directCall;
}

bool _isSameClass(_ParsedMember caller, _ParsedMember target) {
  if (caller.isStatic ||
      caller.kind == _MemberKind.factory ||
      caller.kind == _MemberKind.constructor) {
    return false;
  }
  final callerCls = caller.enclosingClass;
  final targetCls = target.enclosingClass;
  return callerCls != null && callerCls == targetCls;
}

_ParsedMember? _resolveDirectCallTarget(
  _ParsedProgram program,
  String payload, {
  required bool preferSetter,
}) {
  final sep = payload.indexOf('::');
  if (sep == -1) return null;
  final libPart = payload.substring(0, sep).trim();
  final memberPart = payload.substring(sep + 2).trim();

  final lib = libPart.startsWith('library ')
      ? program.byUri[libPart.substring('library '.length)]
      : (program.byLibName[libPart] ?? program.byUri[libPart]);
  if (lib == null) return null;

  final dot = memberPart.indexOf('.');
  if (dot == -1) {
    final setterKey = memberPart.endsWith('=') ? memberPart : '$memberPart=';
    return preferSetter
        ? (lib.topLevelMembers[setterKey] ?? lib.topLevelMembers[memberPart])
        : (lib.topLevelMembers[memberPart] ?? lib.topLevelMembers[setterKey]);
  }
  final cls = lib.classes[memberPart.substring(0, dot)];
  if (cls == null) return null;
  return _lookupMemberOrSetter(
    program,
    cls,
    memberPart.substring(dot + 1),
    preferSetter: preferSetter,
  );
}

_ParsedMember? _lookupMemberOrSetter(
  _ParsedProgram program,
  _ParsedClass cls,
  String rawName, {
  required bool preferSetter,
}) {
  final base = rawName.isEmpty || rawName == '•' ? 'new' : rawName;
  final setter = base.endsWith('=') ? base : '$base=';
  final primary = preferSetter ? setter : base;
  final fallback = preferSetter ? base : setter;
  return program.memberByKey[kernelMemberKey(
        cls.library.importUri,
        cls.name,
        primary,
      )] ??
      program.memberByKey[kernelMemberKey(
        cls.library.importUri,
        cls.name,
        fallback,
      )];
}

final RegExp _newCtorRe = RegExp(
  r'\b(?:new|const)\s+([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)::([a-zA-Z0-9_$•]+)',
);
final RegExp _initCtorRe = RegExp(
  r'\b(?:super|this)\s+([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)::([a-zA-Z0-9_$•]+)',
);
final RegExp _superMemberRe = RegExp(
  r'\bsuper\.\{([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)::([^}]+)\}',
);

void _emitAllocationEdges(
  String code,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind baseKind,
) {
  final allocKind = baseKind == RetainerEdgeKind.directCall
      ? RetainerEdgeKind.allocation
      : baseKind;
  for (final m in _newCtorRe.allMatches(code)) {
    final cls = _resolveClassRef(ctx.program, m.group(1)!, m.group(2)!);
    if (cls == null) continue;
    ctx.addAllocationEdge(fromId, cls, allocKind);
    _wireConstructorRef(ctx, fromId, cls, m.group(3)!, baseKind);
  }
}

void _emitInitAndSuperEdges(
  String code,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind baseKind,
) {
  for (final m in _initCtorRe.allMatches(code)) {
    final cls = _resolveClassRef(ctx.program, m.group(1)!, m.group(2)!);
    if (cls == null) continue;
    _wireConstructorRef(ctx, fromId, cls, m.group(3)!, baseKind);
  }
  for (final m in _superMemberRe.allMatches(code)) {
    final isSetter = _isFollowedByAssignment(code, m.end);
    final memberName = _normalizeMemberToken(
      m.group(3)!,
      isCtor: false,
      isSet: isSetter,
    );
    final target =
        _resolveSuperConcreteMember(
          ctx.program,
          caller.enclosingClass,
          memberName,
          isSetter: isSetter,
        ) ??
        _lookupClassMember(ctx.program, m.group(1)!, m.group(2)!, m.group(3)!);
    if (target != null && target.isConcrete) {
      ctx.builder.addEdge(
        from: fromId,
        to: ctx.internMember(target),
        kind: baseKind,
      );
    }
  }
}

void _wireConstructorRef(
  _GraphWiringContext ctx,
  int fromId,
  _ParsedClass cls,
  String rawCtor,
  RetainerEdgeKind kind,
) {
  final ctorName = _normalizeMemberToken(rawCtor, isCtor: true, isSet: false);
  final ctor = ctx
      .program
      .memberByKey[kernelMemberKey(cls.library.importUri, cls.name, ctorName)];
  if (ctor != null && ctor.isConcrete) {
    ctx.builder.addEdge(from: fromId, to: ctx.internMember(ctor), kind: kind);
  }
}

_ParsedMember? _resolveSuperConcreteMember(
  _ParsedProgram program,
  _ParsedClass? callerClass,
  String memberName, {
  required bool isSetter,
}) {
  if (callerClass == null) return null;
  final visited = <_ParsedClass>{callerClass};
  var cursor = _resolveOptionalClassRef(program, callerClass.superRef);
  while (cursor != null && visited.add(cursor)) {
    final found = _findConcreteMemberInClass(
      cursor,
      memberName,
      isSetter: isSetter,
    );
    if (found != null) return found;
    final mixinCls = _resolveOptionalClassRef(program, cursor.mixinRef);
    if (mixinCls != null) {
      final fromMixin = _findConcreteMemberInClass(
        mixinCls,
        memberName,
        isSetter: isSetter,
      );
      if (fromMixin != null) return fromMixin;
    }
    cursor = _resolveOptionalClassRef(program, cursor.superRef);
  }
  return null;
}

_ParsedMember? _findConcreteMemberInClass(
  _ParsedClass cls,
  String memberName, {
  required bool isSetter,
}) {
  for (final member in cls.members) {
    if (!member.isConcreteInstanceMember) continue;
    if (member.name != memberName) continue;
    if (isSetter && member.kind != _MemberKind.setter) continue;
    if (!isSetter && member.kind == _MemberKind.setter) continue;
    return member;
  }
  return null;
}

void _emitConstantEdges(
  String code,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind baseKind,
) {
  final constKind = baseKind == RetainerEdgeKind.directCall
      ? RetainerEdgeKind.constRef
      : baseKind;
  for (final m in _constRefRe.allMatches(code)) {
    final resolved = ctx.constants.resolve(m.group(0)!);
    if (identical(resolved, _ResolvedConstant.empty)) continue;
    _wireResolvedConstant(resolved, fromId, ctx, constKind);
  }
}

void _wireResolvedConstant(
  _ResolvedConstant resolved,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind constKind,
) {
  for (final (prefix, clsName) in resolved.allocatedClasses) {
    _addConcreteAllocation(ctx, fromId, prefix, clsName, constKind);
  }
  for (final (prefix, clsName) in resolved.ctorTearOffClasses) {
    _addConcreteAllocation(ctx, fromId, prefix, clsName, constKind);
  }
  for (final (prefix, clsName, memberName) in resolved.tearOffMembers) {
    final target = clsName == null
        ? ctx.program.byPrefix[prefix]?.topLevelMembers[memberName]
        : _lookupClassMember(ctx.program, prefix, clsName, memberName);
    if (target != null && target.isConcrete) {
      ctx.builder.addEdge(
        from: fromId,
        to: ctx.internMember(target),
        kind: constKind,
      );
    }
  }
}

void _addConcreteAllocation(
  _GraphWiringContext ctx,
  int fromId,
  String prefix,
  String clsName,
  RetainerEdgeKind kind,
) {
  final cls = _resolveClassRef(ctx.program, prefix, clsName);
  if (cls != null && !cls.isAbstract) {
    ctx.addAllocationEdge(fromId, cls, kind);
  }
}

final RegExp _instanceAccessRe = RegExp(
  r'(?:\.|==)\{([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)::([^}]+)\}',
);

void _emitInstanceSelectorEdges(
  String code,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx,
  Map<String, int> devirtNameCounts, {
  required bool inPlatformBranch,
}) {
  final edgeKind = inPlatformBranch
      ? RetainerEdgeKind.platformBranch
      : RetainerEdgeKind.selectorCall;

  for (final m in _instanceAccessRe.allMatches(code)) {
    if (m.start >= 5 && code.startsWith('super', m.start - 5)) {
      continue;
    }
    _emitSingleInstanceAccess(
      code,
      m,
      caller,
      fromId,
      ctx,
      devirtNameCounts,
      edgeKind,
    );
  }
}

void _emitSingleInstanceAccess(
  String code,
  RegExpMatch m,
  _ParsedMember caller,
  int fromId,
  _GraphWiringContext ctx,
  Map<String, int> devirtNameCounts,
  RetainerEdgeKind edgeKind,
) {
  final isEquals = code.codeUnitAt(m.start) == 0x3D;
  final isSetter = _isFollowedByAssignment(code, m.end);
  final isCall = isEquals || isSetter || _isFollowedByCall(code, m.end);
  final memberName = _normalizeMemberToken(
    m.group(3)!,
    isCtor: false,
    isSet: isSetter,
  );

  if (_consumeDevirtCount(devirtNameCounts, memberName, isSetter: isSetter)) {
    return;
  }

  final ifaceMember = _lookupInterfaceMember(
    ctx,
    m.group(1)!,
    m.group(2)!,
    memberName,
    isSetter: isSetter,
  );
  if (ifaceMember == null) return;
  final selectorId = isCall
      ? ifaceMember.attrs.methodOrSetterSelectorId
      : ifaceMember.attrs.getterSelectorId;
  if (selectorId <= 0) return;
  final selNodeId = ctx.internTableSelector(
    selectorId,
    isGetter: !isCall,
    exemplar: ifaceMember,
  );
  ctx.builder.addEdge(
    from: fromId,
    to: selNodeId,
    kind: edgeKind,
    isCrossPackage: isCrossPackageUris(
      caller.library.importUri,
      ifaceMember.library.importUri,
    ),
  );
}

bool _isFollowedByCall(String code, int start) {
  var i = start;
  while (i < code.length && code.codeUnitAt(i) == 0x7B) {
    final close = code.indexOf('}', i);
    if (close == -1) break;
    i = close + 1;
  }
  if (i < code.length && code.codeUnitAt(i) == 0x3C) {
    final close = _findBalancedAngleEnd(code, i);
    if (close != -1) i = close + 1;
  }
  return i < code.length && code.codeUnitAt(i) == 0x28;
}

bool _isFollowedByAssignment(String code, int start) {
  var i = start;
  while (i < code.length && code.codeUnitAt(i) == 0x7B) {
    final close = code.indexOf('}', i);
    if (close == -1) break;
    i = close + 1;
  }
  i = _skipSpaces(code, i);
  if (i >= code.length || code.codeUnitAt(i) != 0x3D) return false;
  return i + 1 >= code.length || code.codeUnitAt(i + 1) != 0x3D;
}

String _skipBalancedAnglePrefix(String text) {
  final end = _findBalancedAngleEnd(text, 0);
  return end == -1 ? text : text.substring(end + 1);
}

int _findBalancedAngleEnd(String text, int openIndex) {
  var depth = 0;
  for (var i = openIndex; i < text.length; i++) {
    final c = text.codeUnitAt(i);
    if (c == 0x3C) {
      depth++;
    } else if (c == 0x3E) {
      depth--;
      if (depth == 0) return i;
    }
  }
  return -1;
}

final RegExp _dynAccessRe = RegExp(
  r'\{dynamic\}\.([a-zA-Z0-9_$]+|\[\]=?|[+\-*/%~<>=&|^]+)',
);
final RegExp _dynSetRe = RegExp(r'\.\{dynamic\}([a-zA-Z0-9_$]+)\s*=');

bool _consumeDevirtCount(
  Map<String, int> counts,
  String memberName, {
  required bool isSetter,
}) {
  final direct = counts[memberName] ?? 0;
  if (direct > 0) {
    counts[memberName] = direct - 1;
    return true;
  }
  if (isSetter && memberName.endsWith('=')) {
    final bare = memberName.substring(0, memberName.length - 1);
    final bareCount = counts[bare] ?? 0;
    if (bareCount > 0) {
      counts[bare] = bareCount - 1;
      return true;
    }
  }
  return false;
}

void _emitDynamicSelectorEdges(
  String code,
  int fromId,
  _GraphWiringContext ctx,
  Map<String, int> devirtNameCounts, {
  required bool inPlatformBranch,
}) {
  final edgeKind = inPlatformBranch
      ? RetainerEdgeKind.platformBranch
      : RetainerEdgeKind.selectorCall;

  for (final m in _dynAccessRe.allMatches(code)) {
    final name = m.group(1)!;
    if (_consumeDevirtCount(devirtNameCounts, name, isSetter: false)) continue;
    final isCall = _isFollowedByCall(code, m.end);
    final selId = ctx.internDynamicSelector(name, isGetter: !isCall);
    ctx.builder.addEdge(from: fromId, to: selId, kind: edgeKind);
  }
  for (final m in _dynSetRe.allMatches(code)) {
    final name = '${m.group(1)!}=';
    if (_consumeDevirtCount(devirtNameCounts, name, isSetter: true)) continue;
    final selId = ctx.internDynamicSelector(name, isGetter: false);
    ctx.builder.addEdge(from: fromId, to: selId, kind: edgeKind);
  }
}

final RegExp _threePartRefRe = RegExp(
  r'([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$&]+)::([a-zA-Z0-9_$•|#-]+)',
);
final RegExp _twoPartRefRe = RegExp(
  r'(?<![:\w$])([a-zA-Z0-9_$]+)::([a-zA-Z0-9_$|#-]+(?:\[\]=?)?)(?!::)',
);

void _emitStaticClassEdges(
  String code,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind baseKind,
) {
  for (final m in _threePartRefRe.allMatches(code)) {
    if (_isExcludedThreePartContext(code, m.start, m.end)) continue;
    final isSetter = _isFollowedByAssignment(code, m.end);
    final target = _lookupClassMember(
      ctx.program,
      m.group(1)!,
      m.group(2)!,
      m.group(3)!,
      isSetter: isSetter,
    );
    if (target == null || !target.isConcrete || target.isInstanceMember) {
      continue;
    }
    ctx.builder.addEdge(
      from: fromId,
      to: ctx.internMember(target),
      kind: _staticRefEdgeKind(target, baseKind),
    );
  }
}

void _emitTopLevelEdges(
  String code,
  int fromId,
  _GraphWiringContext ctx,
  RetainerEdgeKind baseKind,
) {
  for (final m in _twoPartRefRe.allMatches(code)) {
    final lib = ctx.program.byPrefix[m.group(1)!];
    if (lib == null) continue;
    final rawName = m.group(2)!;
    final isSetter = _isFollowedByAssignment(code, m.end);
    final target = isSetter
        ? (lib.topLevelMembers['$rawName='] ?? lib.topLevelMembers[rawName])
        : lib.topLevelMembers[rawName];
    if (target == null || !target.isConcrete) continue;
    ctx.builder.addEdge(
      from: fromId,
      to: ctx.internMember(target),
      kind: _staticRefEdgeKind(target, baseKind),
    );
  }
}

RetainerEdgeKind _staticRefEdgeKind(
  _ParsedMember target,
  RetainerEdgeKind baseKind,
) => target.kind == _MemberKind.field && baseKind == RetainerEdgeKind.directCall
    ? RetainerEdgeKind.fieldInit
    : baseKind;

bool _isExcludedThreePartContext(String code, int start, int end) {
  if (start >= 2 && code.codeUnitAt(start - 1) == 0x7B) {
    final prev = code.codeUnitAt(start - 2);
    if (prev == 0x2E || prev == 0x3D) return true;
  }
  if (!_isFollowedByAssignment(code, end)) return false;
  var prevIdx = start - 1;
  while (prevIdx >= 0 && code.codeUnitAt(prevIdx) == 0x20) {
    prevIdx--;
  }
  if (prevIdx < 0) return false;
  final c = code.codeUnitAt(prevIdx);
  return c == 0x3A || c == 0x2C;
}

// ---------------------------------------------------------------------------
// Resolution & low-level string utilities
// ---------------------------------------------------------------------------

_ParsedClass? _resolveClassRef(
  _ParsedProgram program,
  String prefix,
  String className,
) => program.byPrefix[prefix]?.classes[className];

_ParsedMember? _resolvePrefixedMember(_ParsedProgram program, String rawRef) {
  final parts = rawRef.split('::');
  if (parts.length == 2) {
    return program.byPrefix[parts[0]]?.topLevelMembers[parts[1]];
  }
  if (parts.length >= 3) {
    return _lookupClassMember(
      program,
      parts[0],
      parts[1],
      parts.sublist(2).join('::'),
    );
  }
  return null;
}

_ParsedMember? _lookupClassMember(
  _ParsedProgram program,
  String prefix,
  String clsName,
  String rawMember, {
  bool isSetter = false,
}) {
  final cls = _resolveClassRef(program, prefix, clsName);
  if (cls == null) return null;
  if (isSetter) {
    return _lookupMemberOrSetter(program, cls, rawMember, preferSetter: true);
  }
  final name = _normalizeMemberToken(rawMember, isCtor: false, isSet: false);
  final direct = program
      .memberByKey[kernelMemberKey(cls.library.importUri, cls.name, name)];
  if (direct != null) return direct;
  if (rawMember == '•') {
    return program.memberByKey[kernelMemberKey(
      cls.library.importUri,
      cls.name,
      'new',
    )];
  }
  return null;
}

_ParsedMember? _lookupInterfaceMember(
  _GraphWiringContext ctx,
  String prefix,
  String clsName,
  String memberName, {
  required bool isSetter,
}) {
  final slot = isSetter ? 'set' : 'get_or_method';
  final direct = ctx.interfaceIndex['$prefix::$clsName::$memberName::$slot'];
  if (direct != null) return direct;
  if (isSetter) {
    final noEq = memberName.endsWith('=')
        ? memberName.substring(0, memberName.length - 1)
        : memberName;
    return ctx.interfaceIndex['$prefix::$clsName::$noEq::get_or_method'];
  }
  return null;
}

int _leadingSpaces(String line) {
  var count = 0;
  while (count < line.length && line.codeUnitAt(count) == 0x20) {
    count++;
  }
  return count;
}

int _skipSpaces(String text, int index) {
  var i = index;
  while (i < text.length && text.codeUnitAt(i) == 0x20) {
    i++;
  }
  return i;
}

(String, int)? _readWord(String text, int start) {
  final i = _skipSpaces(text, start);
  if (i >= text.length) return null;
  var end = i;
  while (end < text.length && text.codeUnitAt(end) != 0x20) {
    end++;
  }
  return (text.substring(i, end), end);
}

String _stripLeadingBlockComments(String text) {
  var cur = text.trimLeft();
  while (cur.startsWith('/*')) {
    final close = cur.indexOf('*/', 2);
    if (close == -1) break;
    cur = cur.substring(close + 2).trimLeft();
  }
  return cur;
}

int _findTopLevelChar(String text, int targetCodeUnit) {
  var depth = 0;
  for (var i = 0; i < text.length; i++) {
    final c = text.codeUnitAt(i);
    if (c == 0x22) {
      i = _skipQuotedLiteral(text, i, 0x22) - 1;
      continue;
    }
    if (c == 0x28 || c == 0x3C || c == 0x5B) {
      depth++;
    } else if ((c == 0x29 || c == 0x3E || c == 0x5D) && depth > 0) {
      depth--;
    } else if (c == targetCodeUnit && depth == 0) {
      return i;
    }
  }
  return -1;
}

int _netBraces(String line) {
  var delta = 0;
  var i = 0;
  while (i < line.length) {
    final c = line.codeUnitAt(i);
    if (c == 0x22 || c == 0x27) {
      i = _skipQuotedLiteral(line, i, c);
      continue;
    }
    final afterComment = _trySkipBlockComment(line, i);
    if (afterComment != -1) {
      i = afterComment;
      continue;
    }
    if (c == 0x7B) delta++;
    if (c == 0x7D) delta--;
    i++;
  }
  return delta;
}
