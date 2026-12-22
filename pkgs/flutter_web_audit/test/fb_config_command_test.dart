@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:test/test.dart';
import 'package:test_descriptor/test_descriptor.dart' as d;
import 'package:test_process/test_process.dart';

void main() {
  test('fb-config generates 6-rule last-match-wins stack with max-age=0, '
      'must-revalidate', () async {
    final targetFile = '${d.sandbox}/firebase.json';

    final process = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
    ]);

    await expectLater(
      process.stdout,
      emitsThrough('✅ Successfully updated $targetFile with caching rules.'),
    );
    await process.shouldExit(0);

    final file = File(targetFile);
    expect(file.existsSync(), isTrue);

    final config = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
    final hosting = config['hosting']! as Map<String, Object?>;

    expect(hosting, containsPair('public', 'build/web'));
    expect(
      hosting,
      containsPair(
        'predeploy',
        contains('flutter build web --wasm --web-content-hash'),
      ),
    );

    final headers = hosting['headers']! as List<Object?>;
    expect(headers, hasLength(6));

    final expectedRules = <(String, String)>[
      ('**', 'max-age=0, must-revalidate'),
      ('flutter_build/**', 'public, max-age=31536000, immutable'),
      ('**/main.dart.*.{js,wasm,mjs}', 'public, max-age=31536000, immutable'),
      ('assets/**', 'public, max-age=31536000, immutable'),
      (
        'assets/@(AssetManifest.json|AssetManifest.bin|AssetManifest.bin.json|FontManifest.json|NOTICES)',
        'max-age=0, must-revalidate',
      ),
      ('404.html', 'max-age=0, must-revalidate'),
    ];

    for (var i = 0; i < expectedRules.length; i++) {
      final rule = headers[i] as Map<String, Object?>;
      expect(rule, containsPair('source', expectedRules[i].$1));
      final h = rule['headers']! as List<Object?>;
      expect(h[0], containsPair('value', expectedRules[i].$2));
    }
  });

  test('fb-config migrates legacy v0.1.0 no-cache rules in-place without '
      'duplication', () async {
    final targetFile = '${d.sandbox}/firebase.json';
    await d
        .file(
          'firebase.json',
          jsonEncode(<String, Object?>{
            'hosting': <String, Object?>{
              'public': 'build/web',
              'headers': <Map<String, Object>>[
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
                  'source': '**/{index.html,flutter_bootstrap.js,flutter.js,flutter_service_worker.js,manifest.json,version.json}',
                  'headers': <Map<String, String>>[
                    <String, String>{
                      'key': 'Cache-Control',
                      'value': 'no-cache, no-store, must-revalidate',
                    },
                  ],
                },
                <String, Object>{
                  'source': '**/*.part.{js,wasm}',
                  'headers': <Map<String, String>>[
                    <String, String>{
                      'key': 'Cache-Control',
                      'value': 'no-cache, no-store, must-revalidate',
                    },
                  ],
                },
                <String, Object>{
                  'source': '**/_module*.wasm',
                  'headers': <Map<String, String>>[
                    <String, String>{
                      'key': 'Cache-Control',
                      'value': 'no-cache, no-store, must-revalidate',
                    },
                  ],
                },
              ],
            },
          }),
        )
        .create();

    final process = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
    ]);

    await expectLater(
      process.stdout,
      emitsThrough('✅ Successfully updated $targetFile with caching rules.'),
    );
    await process.shouldExit(0);

    final rawJson = File(targetFile).readAsStringSync();
    expect(rawJson, isNot(contains('no-store')));

    final config = jsonDecode(rawJson) as Map<String, Object?>;
    final hosting = config['hosting']! as Map<String, Object?>;
    final headers = hosting['headers']! as List<Object?>;
    expect(headers, hasLength(6));
  });

  test(
    'fb-config appends --web-content-hash and tightens unguarded SPA '
    'rewrite "**" -> "/index.html" to exclude static assets (F-05)',
    () async {
      await d
          .file(
            'firebase.json',
            jsonEncode(<String, Object?>{
              'hosting': <String, Object?>{
                'public': 'custom/dir',
                'predeploy': <String>[
                  'npm run build',
                  'flutter build web --release',
                ],
                'rewrites': <Object>[
                  <String, String>{
                    'source': '**',
                    'destination': '/index.html',
                  },
                ],
              },
            }),
          )
          .create();

      final targetFile = '${d.sandbox}/firebase.json';
      final process = await TestProcess.start('dart', <String>[
        'run',
        'bin/flutter_web_audit.dart',
        'fb-config',
        '--file',
        targetFile,
      ]);

      await expectLater(
        process.stdout,
        emitsThrough('✅ Successfully updated $targetFile with caching rules.'),
      );
      await process.shouldExit(0);

      final config = jsonDecode(
        File(targetFile).readAsStringSync(),
      ) as Map<String, Object?>;
      final hosting = config['hosting']! as Map<String, Object?>;

      expect(hosting, containsPair('public', 'custom/dir')); // Preserved
      final rewrites = hosting['rewrites']! as List<Object?>;
      expect(rewrites, isNotEmpty);
      expect(
        rewrites[0],
        containsPair(
          'source',
          '/{,!(assets|canvaskit|flutter_build|icons|main.dart.*),'
              '!(assets|canvaskit|flutter_build|icons|main.dart.*)/**}',
        ),
      );

      final predeploy = hosting['predeploy']! as List<Object?>;
      expect(predeploy[0], 'npm run build');
      expect(
        predeploy[1],
        'flutter build web --release --wasm --web-content-hash',
      );
    },
  );

  test('fb-config --check audits without modifying disk and exits 1 when '
      'updates are needed, 0 when up to date', () async {
    final targetFile = '${d.sandbox}/firebase.json';
    await d
        .file(
          'firebase.json',
          jsonEncode(<String, Object?>{
            'hosting': <String, Object?>{'public': 'build/web'},
          }),
        )
        .create();
    final originalText = File(targetFile).readAsStringSync();

    final staleCheck = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
      '--check',
    ]);
    await expectLater(
      staleCheck.stdout,
      emitsThrough(contains('needs updates')),
    );
    await staleCheck.shouldExit(1);
    expect(File(targetFile).readAsStringSync(), originalText);

    final apply = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
    ]);
    await apply.shouldExit(0);

    final cleanCheck = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
      '--check',
    ]);
    await expectLater(
      cleanCheck.stdout,
      emitsThrough('✅ $targetFile is up to date.'),
    );
    await cleanCheck.shouldExit(0);
  });

  test('fb-config exits 64 on unexpected positional arguments without '
      'mutating files', () async {
    final packageRoot = Directory.current.path;
    final packageConfig = (await Isolate.packageConfig)!;
    final process = await TestProcess.start('dart', <String>[
      '--packages=${packageConfig.toFilePath()}',
      '$packageRoot/bin/flutter_web_audit.dart',
      'fb-config',
      'some/firebase.json',
    ], workingDirectory: d.sandbox);
    await expectLater(
      process.stderr,
      emitsThrough(contains('Unexpected positional arguments')),
    );
    await process.shouldExit(64);
    expect(File('${d.sandbox}/firebase.json').existsSync(), isFalse);
  });

  test('fb-config --site scopes updates to the named site only', () async {
    final targetFile = '${d.sandbox}/firebase.json';
    await d
        .file(
          'firebase.json',
          jsonEncode(<String, Object?>{
            'hosting': <Object?>[
              <String, Object?>{'site': 'docs', 'public': 'docs/build'},
              <String, Object?>{'site': 'app', 'public': 'build/web'},
            ],
          }),
        )
        .create();

    final process = await TestProcess.start('dart', <String>[
      'run',
      'bin/flutter_web_audit.dart',
      'fb-config',
      '--file',
      targetFile,
      '--site',
      'app',
    ]);
    await process.shouldExit(0);

    final config =
        jsonDecode(File(targetFile).readAsStringSync()) as Map<String, Object?>;
    final hosting = config['hosting']! as List<Object?>;
    expect(
      (hosting[0]! as Map<String, Object?>).containsKey('headers'),
      isFalse,
    );
    expect((hosting[1]! as Map<String, Object?>)['headers'], hasLength(6));
  });
}
