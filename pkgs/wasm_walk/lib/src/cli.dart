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

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:args/command_runner.dart';
import 'package:io/io.dart';

import 'instrumentor.dart';
import 'manifest.dart';
import 'retainers_command.dart';
import 'treemap_exporter.dart';
import 'walk_server.dart';

/// Runs the `wasm_walk` command-line interface and returns a POSIX exit code.
Future<int> runWasmWalkCli(
  List<String> args, {
  StringSink? out,
  StringSink? err,
  Future<void>? serveStopSignal,
}) async {
  final outSink = out ?? stdout;
  final errSink = err ?? stderr;
  final runner = _WasmWalkCommandRunner(
    outSink: outSink,
    serveStopSignal: serveStopSignal,
  );

  try {
    final code = await runner.run(args);
    return code ?? ExitCode.success.code;
  } on UsageException catch (e) {
    errSink.writeln(e);
    return ExitCode.usage.code;
  } on FileSystemException catch (e) {
    final suffix = e.path == null ? '' : ': ${e.path}';
    errSink.writeln('File error (${e.message})$suffix');
    return ExitCode.noInput.code;
  } on FormatException catch (e) {
    errSink.writeln('Invalid input format: ${e.message}');
    return ExitCode.data.code;
  } on AlreadyInstrumentedException catch (e) {
    errSink.writeln('Error: $e');
    return ExitCode.software.code;
  }
}

final class _WasmWalkCommandRunner extends CommandRunner<int> {
  final StringSink outSink;

  _WasmWalkCommandRunner({
    required this.outSink,
    required Future<void>? serveStopSignal,
  }) : super(
         'wasm_walk',
         'Post-compile WasmGC binary instrumentor and interactive walk '
             'coverage profiler.',
       ) {
    addCommand(_InstrumentCommand(outSink));
    addCommand(_ReportCommand(outSink));
    addCommand(RetainersCommand(outSink));
    addCommand(_ServeCommand(outSink, serveStopSignal));
  }

  @override
  void printUsage() => outSink.writeln(usage);
}

final class _InstrumentCommand extends Command<int> {
  final StringSink _out;

  _InstrumentCommand(this._out) {
    argParser
      ..addOption(
        'input',
        abbr: 'i',
        mandatory: true,
        help: 'Path to the uninstrumented .wasm binary.',
      )
      ..addOption(
        'output',
        abbr: 'o',
        mandatory: true,
        help: 'Path to write the instrumented .wasm binary.',
      )
      ..addOption(
        'manifest',
        abbr: 'm',
        help:
            'Path to write probe_manifest.json '
            '(defaults to <output-dir>/probe_manifest.json).',
      )
      ..addOption(
        'source-map',
        help:
            'Explicit input .wasm.map path (auto-detected alongside --input '
            'when omitted).',
      )
      ..addOption(
        'coverage-export',
        defaultsTo: '__cov',
        help: 'Exported WebAssembly linear memory name for 1-byte probes.',
      )
      ..addFlag(
        'functions-only',
        negatable: false,
        help:
            'Instrument function entries only (skip inner control-flow '
            'blocks).',
      );
  }

  @override
  String get name => 'instrument';

  @override
  String get description =>
      'Rewrite a compiled .wasm binary with zero-index-shift __cov hit probes.';

  @override
  int run() {
    final args = argResults!;
    final inputPath = args.option('input')!;
    final outputPath = args.option('output')!;
    final manifestPath = args.option('manifest');
    final sourceMapPath = args.option('source-map');
    final coverageExport = args.option('coverage-export')!;
    final functionsOnly = args.flag('functions-only');

    final result = instrumentWasmFile(
      inputWasmPath: inputPath,
      outputWasmPath: outputPath,
      manifestPath: manifestPath,
      sourceMapPath: sourceMapPath,
      options: InstrumentOptions(
        coverageExportName: coverageExport,
        instrumentBlocks: !functionsOnly,
      ),
    );

    final m = result.manifest;
    _out
      ..writeln('Instrumented ${m.moduleName}:')
      ..writeln(
        '  Probes: ${m.probes.length} '
        '(memory index ${m.coverageMemoryIndex} "${m.coverageExportName}", '
        '${m.coveragePages} page(s))',
      )
      ..writeln(
        '  Wasm size: ${m.originalWasmBytes} B -> '
        '${m.instrumentedWasmBytes} B '
        '(Code bytes tracked: ${m.uninstrumentedCodeBytes} B)',
      );
    return ExitCode.success.code;
  }
}

final class _ReportCommand extends Command<int> {
  final StringSink _out;

  _ReportCommand(this._out) {
    argParser
      ..addOption(
        'manifest',
        abbr: 'm',
        mandatory: true,
        help: 'Path to probe_manifest.json.',
      )
      ..addMultiOption(
        'snapshot',
        abbr: 's',
        splitCommas: false,
        help:
            'Path(s) to captured __cov bitmap snapshot (.bin). '
            'Repeat to union multiple walk epochs.',
      )
      ..addOption(
        'baseline',
        abbr: 'b',
        help: 'Optional prior epoch bitmap (.bin) to compute newly hit delta.',
      )
      ..addOption(
        'out-dir',
        abbr: 'o',
        help:
            'Directory to write Dart DevTools treemap JSON files '
            '(total_wasm.json, hit_wasm.json, unhit_wasm.json).',
      )
      ..addOption(
        'top',
        defaultsTo: '15',
        help: 'Maximum cold functions to display in summary output.',
      )
      ..addFlag(
        'json',
        negatable: false,
        help: 'Emit machine-readable CoverageReport JSON to stdout.',
      );
  }

  @override
  String get name => 'report';

  @override
  String get description =>
      'Join a captured __cov bitmap with probe_manifest.json and export '
      'DevTools treemaps.';

  @override
  int run() {
    final args = argResults!;
    final manifestPath = args.option('manifest')!;
    final snapshotPaths = args.multiOption('snapshot');
    if (snapshotPaths.isEmpty) {
      usageException('Option snapshot is mandatory.');
    }
    final baselinePath = args.option('baseline');
    final outDir = args.option('out-dir');
    final topRaw = args.option('top')!;
    final top = int.tryParse(topRaw);
    if (top == null || top < 0) {
      usageException(
        'Expected a non-negative integer for --top, got "$topRaw".',
      );
    }

    final manifest = ProbeManifest.decodeJson(
      _readRequiredFile(manifestPath).readAsStringSync(),
    );
    final hitBitmap = mergeHitBitmaps(
      snapshotPaths.map((path) => _readRequiredFile(path).readAsBytesSync()),
    );
    final baselineBitmap = baselinePath == null
        ? null
        : _readRequiredFile(baselinePath).readAsBytesSync();

    final report = buildCoverageReport(
      manifest,
      hitBitmap,
      baselineBitmap: baselineBitmap,
    );

    if (outDir != null) {
      buildDevToolsTreemaps(manifest, hitBitmap).writeToDirectory(outDir);
    }

    if (args.flag('json')) {
      _out.writeln(const JsonEncoder.withIndent('  ').convert(report.toJson()));
    } else {
      _out.writeln(report.formatSummary(topFunctions: top));
      if (outDir != null) {
        _out.writeln('\nWrote DevTools treemaps to $outDir');
      }
    }
    return ExitCode.success.code;
  }
}

final class _ServeCommand extends Command<int> {
  final StringSink _out;
  final Future<void>? _serveStopSignal;

  _ServeCommand(this._out, this._serveStopSignal) {
    argParser
      ..addOption(
        'dir',
        abbr: 'd',
        mandatory: true,
        help: 'Directory containing the instrumented web app.',
      )
      ..addOption(
        'host',
        defaultsTo: '127.0.0.1',
        help: 'Host interface to bind.',
      )
      ..addOption(
        'port',
        abbr: 'p',
        defaultsTo: '8080',
        help: 'TCP port to listen on (0 for ephemeral).',
      )
      ..addOption(
        'snapshot-dir',
        help: 'Optional directory where POSTed snapshots are persisted.',
      )
      ..addOption(
        'coverage-export',
        defaultsTo: '__cov',
        help: 'Exported Wasm coverage memory name.',
      );
  }

  @override
  String get name => 'serve';

  @override
  String get description =>
      'Serve an instrumented web build with COOP/COEP headers and '
      '/__wasm_walk snapshot endpoints.';

  @override
  Future<int> run() async {
    final args = argResults!;
    final portRaw = args.option('port')!;
    final port = int.tryParse(portRaw);
    if (port == null || port < 0 || port > 65535) {
      usageException(
        'Expected TCP port in 0..65535 for --port, got "$portRaw".',
      );
    }

    final server = await WalkServer.start(
      rootDirectory: args.option('dir')!,
      host: args.option('host')!,
      port: port,
      snapshotDirectory: args.option('snapshot-dir'),
      coverageExportName: args.option('coverage-export')!,
    );
    try {
      _out
        ..writeln('wasm_walk serving ${server.rootDirectory} at ${server.url}')
        ..writeln(
          'In browser DevTools console: '
          'await __wasmWalk.snapshot("boot"); __wasmWalk.reset();',
        );
      await (_serveStopSignal ?? ProcessSignal.sigint.watch().first);
    } finally {
      await server.close(force: true);
    }
    return ExitCode.success.code;
  }
}

File _readRequiredFile(String path) {
  final file = File(path);
  if (!file.existsSync()) {
    throw FileSystemException('File does not exist', path);
  }
  return file;
}
