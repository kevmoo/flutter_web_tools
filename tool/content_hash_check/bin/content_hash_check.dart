import 'dart:io';

import 'package:args/args.dart';
import 'package:content_hash_check/content_hash_check.dart';
import 'package:path/path.dart' as p;

ArgParser _buildParser(List<String> defaultSdk) => ArgParser()
  ..addFlag('help', abbr: 'h', negatable: false)
  ..addFlag('list', negatable: false, help: 'List scenarios and exit.')
  ..addMultiOption('sdk', defaultsTo: defaultSdk, help: 'master and/or phase3.')
  ..addOption(
    'flutter-bin',
    defaultsTo: Platform.environment['FLUTTER_BIN'],
    help:
        'Explicit path to a Flutter binary (.../bin/flutter) or SDK root '
        '(overrides --sdk; defaults to FLUTTER_BIN if set).',
  )
  ..addMultiOption(
    'flutter-global-arg',
    help:
        'Extra top-level flag passed to `flutter` before `build web` '
        '(e.g. --flutter-global-arg=--local-web-sdk=wasm_release).',
  )
  ..addMultiOption(
    'scenario',
    abbr: 's',
    help: 'Scenario ids (prefix match). Default: all.',
  )
  ..addMultiOption('only', help: 'Scenario ids to run (alias for --scenario).')
  ..addOption(
    'out',
    abbr: 'o',
    help: 'Results directory (default: results/<timestamp>).',
  )
  ..addOption(
    'work',
    help: 'Scratch directory for builds/profiles (default: /tmp).',
  )
  ..addOption(
    'backend',
    allowed: <String>['sim', 'firebase-emulator', 'firebase-live'],
    defaultsTo: 'sim',
    help: 'Hosting backend (sim, firebase-emulator, or firebase-live).',
  )
  ..addOption(
    'firebase-project',
    defaultsTo: Platform.environment['CONTENT_HASH_FIREBASE_PROJECT'],
    help: 'Firebase project ID (required for --backend=firebase-live).',
  )
  ..addOption(
    'firebase-site',
    defaultsTo: Platform.environment['CONTENT_HASH_FIREBASE_SITE'],
    help: 'Firebase Hosting site ID (required for --backend=firebase-live).',
  )
  ..addFlag('headed', negatable: false, help: 'Run Chromium with a window.');

List<Scenario> _selectScenarios(List<Scenario> scenarios, List<String> wanted) {
  if (wanted.isEmpty) return scenarios;
  return scenarios
      .where((s) => wanted.any((w) => s.id == w || s.id.startsWith('$w.')))
      .toList();
}

void _printScenarioOutcome(ScenarioResult result, Duration elapsed) {
  stdout.writeln(
    '${result.verdict.name.toUpperCase()} (${elapsed.inSeconds}s)',
  );
  for (final step in result.steps) {
    for (final c in step.checks.where((c) => !c.passed)) {
      final suffix = c.detail.isEmpty ? '' : ' — ${c.detail}';
      stdout.writeln('     ✗ ${step.title}: ${c.name}$suffix');
    }
  }
  if (result.error != null) {
    stdout.writeln('     ! ${result.error!.split('\n').first}');
  }
}

Future<void> main(List<String> argv) async {
  final defaultSdk =
      Platform.environment.containsKey('CONTENT_HASH_FLUTTER_PHASE3')
      ? <String>['phase3']
      : <String>['master'];
  final parser = _buildParser(defaultSdk);
  final args = parser.parse(argv);
  if (args['help'] as bool) {
    stdout.writeln(
      'Usage: dart run bin/content_hash_check.dart [options]\n${parser.usage}',
    );
    return;
  }

  final scenarios = allScenarios();
  if (args['list'] as bool) {
    for (final s in scenarios) {
      stdout.writeln(
        '${s.id.padRight(24)} ${s.title}\n${' ' * 25}${s.description}',
      );
    }
    return;
  }

  final String backend = args['backend'] as String;
  final String? firebaseProject = args['firebase-project'] as String?;
  final String? firebaseSite = args['firebase-site'] as String?;
  if (backend == 'firebase-live' &&
      (firebaseProject == null ||
          firebaseProject.isEmpty ||
          firebaseSite == null ||
          firebaseSite.isEmpty)) {
    stderr.writeln(
      'Error: --backend=firebase-live requires both --firebase-project and '
      '--firebase-site.',
    );
    exit(64);
  }

  final wanted = <String>[
    ...(args['scenario'] as List<String>),
    ...(args['only'] as List<String>),
  ];
  final selected = _selectScenarios(scenarios, wanted);
  if (selected.isEmpty) {
    stderr.writeln('No scenario matches $wanted. Use --list.');
    exit(64);
  }

  final toolRoot = _findToolRoot();
  final workDir = Directory(
    args['work'] as String? ??
        p.join(Directory.systemTemp.path, 'content_hash_work'),
  );
  final outDir = Directory(
    args['out'] as String? ??
        p.join(
          toolRoot.path,
          'results',
          DateTime.now()
              .toUtc()
              .toIso8601String()
              .replaceAll(':', '-')
              .split('.')
              .first,
        ),
  );
  final builder = Builder(
    sampleAppDir: Directory(p.join(toolRoot.path, 'sample_app')),
    workDir: workDir,
  );

  final results = <ScenarioResult>[];
  final sdkVersions = <String, String>{};
  final String? flutterBin = args['flutter-bin'] as String?;
  final List<String> globalArgs = args['flutter-global-arg'] as List<String>;
  final List<FlutterSdk> sdks =
      (flutterBin != null && flutterBin.trim().isNotEmpty)
      ? <FlutterSdk>[
          FlutterSdk.fromPath(flutterBin.trim(), globalArgs: globalArgs),
        ]
      : <FlutterSdk>[
          for (final label in args['sdk'] as List<String>)
            FlutterSdk.byLabel(label, globalArgs: globalArgs),
        ];
  for (final sdk in sdks) {
    await _runSdkScenarios(
      sdk: sdk,
      selected: selected,
      builder: builder,
      workDir: workDir,
      outDir: outDir,
      headless: !(args['headed'] as bool),
      useFirebaseEmulator: backend == 'firebase-emulator',
      useFirebaseLive: backend == 'firebase-live',
      firebaseProject: firebaseProject,
      firebaseSite: firebaseSite,
      results: results,
      sdkVersions: sdkVersions,
    );
  }
  stdout.writeln('\nResults: ${outDir.path}/summary.md');
  if (results.any((r) => r.verdict != Verdict.pass)) {
    exitCode = 1;
  }
}

Future<void> _runSdkScenarios({
  required FlutterSdk sdk,
  required List<Scenario> selected,
  required Builder builder,
  required Directory workDir,
  required Directory outDir,
  required bool headless,
  required bool useFirebaseEmulator,
  required bool useFirebaseLive,
  required String? firebaseProject,
  required String? firebaseSite,
  required List<ScenarioResult> results,
  required Map<String, String> sdkVersions,
}) async {
  if (!File(sdk.flutterBin).existsSync()) {
    stderr.writeln('SDK ${sdk.label} not found at ${sdk.root.path}');
    exit(1);
  }
  sdkVersions[sdk.label] = await sdk.version();
  stdout.writeln('== SDK ${sdk.label}: ${sdkVersions[sdk.label]}');
  final ctx = ScenarioContext(
    sdk: sdk,
    builder: builder,
    workDir: workDir,
    headless: headless,
    useFirebaseEmulator: useFirebaseEmulator,
    useFirebaseLive: useFirebaseLive,
    firebaseProject: firebaseProject,
    firebaseSite: firebaseSite,
  );
  for (final scenario in selected) {
    stdout.write('-- ${scenario.id} ${scenario.title} ... ');
    final started = DateTime.now();
    final result = await scenario.execute(ctx);
    results.add(result);
    _printScenarioOutcome(result, DateTime.now().difference(started));
    await ReportWriter(outDir).write(results, sdkVersions: sdkVersions);
  }
}

Directory _findToolRoot() {
  final scriptDir = _scriptDirectory();
  final candidates = <Directory>[Directory.current, ?scriptDir];
  for (final start in candidates) {
    final found = _toolRootFrom(start);
    if (found != null) return found;
  }
  throw StateError('Run from inside the flutter_web_audit repo.');
}

Directory? _scriptDirectory() {
  if (Platform.script.scheme != 'file') return null;
  final scriptFile = File.fromUri(Platform.script);
  try {
    return File(scriptFile.resolveSymbolicLinksSync()).parent;
  } on FileSystemException {
    return scriptFile.parent;
  }
}

Directory _resolveDir(Directory dir) {
  try {
    return Directory(dir.resolveSymbolicLinksSync());
  } on FileSystemException {
    return dir.absolute;
  }
}

Directory? _toolRootFrom(Directory start) {
  var dir = _resolveDir(start);
  while (true) {
    if (_isAuditRepoRoot(dir) &&
        Directory(p.join(dir.path, 'tool', 'sample_app')).existsSync()) {
      return Directory(p.join(dir.path, 'tool'));
    }
    if (dir.parent.path == dir.path) return null;
    dir = dir.parent;
  }
}

bool _isAuditRepoRoot(Directory dir) {
  final pkgPubspec = File(
    p.join(dir.path, 'pkgs', 'flutter_web_audit', 'pubspec.yaml'),
  );
  if (pkgPubspec.existsSync()) return true;
  final pubspec = File(p.join(dir.path, 'pubspec.yaml'));
  if (!pubspec.existsSync()) return false;
  try {
    return RegExp(
      r'^name:\s*(?:flutter_web_audit|flutter_web_tools_workspace)\s*$',
      multiLine: true,
    ).hasMatch(pubspec.readAsStringSync());
  } on FileSystemException {
    return false;
  }
}
