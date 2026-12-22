import 'package:flutter_web_audit/flutter_web_audit.dart';
import 'package:test/test.dart';

void main() {
  group('W-03: Wasm-Ready fb-config Predeploy Command '
      '(FirebaseConfig.applyUpdates)', () {
    test('defaults predeploy to "flutter build web --wasm --web-content-hash" '
        'when wasm is true', () {
      final root = <String, Object?>{};
      FirebaseConfig.applyUpdates(root);

      final hosting = root['hosting']! as Map<String, Object?>;
      expect(
        hosting,
        containsPair('predeploy', <String>[
          'flutter build web --wasm --web-content-hash',
        ]),
      );
    });

    test('sets predeploy to "flutter build web --web-content-hash" when wasm '
        'is false', () {
      final root = <String, Object?>{};
      FirebaseConfig.applyUpdates(root, wasm: false);

      final hosting = root['hosting']! as Map<String, Object?>;
      expect(
        hosting,
        containsPair('predeploy', <String>[
          'flutter build web --web-content-hash',
        ]),
      );
    });

    test('preserves --wasm and adds --web-content-hash when upgrading existing '
        '"flutter build web --wasm"', () {
      final root = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': <String>['flutter build web --wasm'],
        },
      };
      FirebaseConfig.applyUpdates(root, wasm: false);

      final hosting = root['hosting']! as Map<String, Object?>;
      expect(
        hosting,
        containsPair('predeploy', <String>[
          'flutter build web --wasm --web-content-hash',
        ]),
      );
    });

    test('adds both --wasm and --web-content-hash to existing '
        '"flutter build web --release" when wasm is true', () {
      final root = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': <String>['flutter build web --release'],
        },
      };
      FirebaseConfig.applyUpdates(root);

      final hosting = root['hosting']! as Map<String, Object?>;
      expect(
        hosting,
        containsPair('predeploy', <String>[
          'flutter build web --release --wasm --web-content-hash',
        ]),
      );
    });

    test('upgrades compound shell commands in-place and replaces '
        '--no-wasm / --no-web-content-hash when wasm is true', () {
      const inputCmd =
          'flutter pub get && flutter build web --release --no-wasm '
          '--no-web-content-hash && echo done';
      const expectedCmd =
          'flutter pub get && flutter build web --release --wasm '
          '--web-content-hash && echo done';
      final root = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': <String>[inputCmd],
        },
      };
      FirebaseConfig.applyUpdates(root);

      final hosting = root['hosting']! as Map<String, Object?>;
      expect(hosting, containsPair('predeploy', <String>[expectedCmd]));
    });

    test('preserves custom string and list predeploy scripts without appending '
        'duplicate flutter build web', () {
      final strRoot = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': 'dart run tool/build.dart --deploy',
        },
      };
      FirebaseConfig.applyUpdates(strRoot);
      expect(
        (strRoot['hosting']! as Map<String, Object?>)['predeploy'],
        'dart run tool/build.dart --deploy',
      );

      final listRoot = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': <String>['./scripts/build_web.sh'],
        },
      };
      FirebaseConfig.applyUpdates(listRoot);
      expect(
        (listRoot['hosting']! as Map<String, Object?>)['predeploy'],
        <String>['./scripts/build_web.sh'],
      );
    });

    test('populates empty string and empty list predeploy fields', () {
      final emptyStrRoot = <String, Object?>{
        'hosting': <String, Object?>{'public': 'build/web', 'predeploy': '   '},
      };
      FirebaseConfig.applyUpdates(emptyStrRoot);
      expect(
        (emptyStrRoot['hosting']! as Map<String, Object?>)['predeploy'],
        <String>['flutter build web --wasm --web-content-hash'],
      );

      final emptyListRoot = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'predeploy': <String>[],
        },
      };
      FirebaseConfig.applyUpdates(emptyListRoot);
      expect(
        (emptyListRoot['hosting']! as Map<String, Object?>)['predeploy'],
        <String>['flutter build web --wasm --web-content-hash'],
      );
    });
  });

  group('Multi-site, header-merge, and check hardening', () {
    test('skips catch-all redirect-only sites when --site is omitted', () {
      final root = <String, Object?>{
        'hosting': <Object?>[
          <String, Object?>{
            'site': 'main-app',
            'public': 'build/web',
            'predeploy': 'dart run tool/build.dart --deploy',
          },
          <String, Object?>{
            'site': 'bouncing',
            'public': 'tool/bouncing_redirect',
            'redirects': <Object?>[
              <String, Object?>{
                'source': '**',
                'destination': 'https://main-app.web.app',
                'type': 301,
              },
            ],
          },
        ],
      };

      FirebaseConfig.applyUpdates(root);

      final sites = root['hosting']! as List<Object?>;
      final app = sites[0]! as Map<String, Object?>;
      final redirect = sites[1]! as Map<String, Object?>;
      expect(app['headers'], hasLength(6));
      expect(app['predeploy'], 'dart run tool/build.dart --deploy');
      expect(redirect.containsKey('headers'), isFalse);
      expect(redirect.containsKey('predeploy'), isFalse);
    });

    test('targets only matching --site or target and throws on unknown '
        'site', () {
      final root = <String, Object?>{
        'hosting': <Object?>[
          <String, Object?>{'site': 'marketing', 'public': 'web_marketing'},
          <String, Object?>{'target': 'app', 'public': 'build/web'},
        ],
      };

      FirebaseConfig.applyUpdates(root, site: 'app');

      final sites = root['hosting']! as List<Object?>;
      expect(
        (sites[0]! as Map<String, Object?>).containsKey('headers'),
        isFalse,
      );
      expect((sites[1]! as Map<String, Object?>)['headers'], hasLength(6));

      expect(
        () => FirebaseConfig.applyUpdates(root, site: 'missing'),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message,
            'message',
            allOf(contains('missing'), contains('marketing, app')),
          ),
        ),
      );
    });

    test('merges non-Cache-Control headers on "**" and legacy globs without '
        'clobbering COOP/COEP', () {
      final root = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'headers': <Object?>[
            <String, Object?>{
              'source': '**',
              'headers': <Object?>[
                <String, String>{
                  'key': 'cache-control',
                  'value': 'max-age=3600',
                },
                <String, String>{
                  'key': 'Cross-Origin-Opener-Policy',
                  'value': 'same-origin',
                },
                <String, String>{
                  'key': 'Cross-Origin-Embedder-Policy',
                  'value': 'require-corp',
                },
              ],
            },
            <String, Object?>{
              'source': '**/*.part.{js,wasm}',
              'headers': <Object?>[
                <String, String>{'key': 'Cache-Control', 'value': 'no-store'},
                <String, String>{'key': 'X-Custom', 'value': 'keep-me'},
              ],
            },
          ],
        },
      };

      FirebaseConfig.applyUpdates(root);
      // Re-run to verify idempotency.
      FirebaseConfig.applyUpdates(root);

      final hosting = root['hosting']! as Map<String, Object?>;
      final headers = (hosting['headers']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(headers, hasLength(7));

      final rootRule = headers.first;
      expect(rootRule['source'], '**');
      final rootEntries = (rootRule['headers']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(rootEntries, <Map<String, String>>[
        <String, String>{
          'key': 'Cache-Control',
          'value': 'max-age=0, must-revalidate',
        },
        <String, String>{
          'key': 'Cross-Origin-Opener-Policy',
          'value': 'same-origin',
        },
        <String, String>{
          'key': 'Cross-Origin-Embedder-Policy',
          'value': 'require-corp',
        },
      ]);

      final legacyKept = headers.last;
      expect(legacyKept['source'], '**/*.part.{js,wasm}');
      expect(legacyKept['headers'], <Map<String, String>>[
        <String, String>{'key': 'X-Custom', 'value': 'keep-me'},
      ]);
    });

    test('includes flutter_build/** immutable header alongside legacy '
        'main.dart.* glob and upgrades 3.50.0 guarded SPA rewrite', () {
      final root = <String, Object?>{
        'hosting': <String, Object?>{
          'public': 'build/web',
          'rewrites': <Object?>[
            <String, String>{
              'source': '!(/assets/**|/canvaskit/**|/icons/**|/main.dart.*)',
              'destination': '/index.html',
            },
          ],
        },
      };

      FirebaseConfig.applyUpdates(root);

      final hosting = root['hosting']! as Map<String, Object?>;
      final headers = (hosting['headers']! as List<Object?>)
          .cast<Map<String, Object?>>();
      final sources = headers.map((Map<String, Object?> h) => h['source']);
      expect(
        sources,
        containsAllInOrder(<String>[
          '**',
          'flutter_build/**',
          '**/main.dart.*.{js,wasm,mjs}',
          'assets/**',
          '404.html',
        ]),
      );

      final rewrites = (hosting['rewrites']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(rewrites.single['source'], FirebaseConfig.guardedSpaRewriteSource);
    });
  });
}
