import 'dart:io';

import 'package:content_hash_check/content_hash_check.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

void main() {
  group('cacheControlFor', () {
    test('strict: hashed files immutable, everything else no-cache', () {
      expect(
        cacheControlFor(HeaderPolicy.strict, 'main.dart.ff283653.js'),
        contains('immutable'),
      );
      expect(
        cacheControlFor(HeaderPolicy.strict, 'main.dart.ff283653.wasm'),
        contains('immutable'),
      );
      expect(
        cacheControlFor(
          HeaderPolicy.strict,
          'flutter_build/ff283653/main.dart_module1.wasm',
        ),
        contains('immutable'),
      );
      expect(
        cacheControlFor(
          HeaderPolicy.strict,
          'cdn/flutter_build/ff283653/main.dart.js_1.part.js',
        ),
        contains('immutable'),
      );
      expect(
        cacheControlFor(
          HeaderPolicy.strict,
          'assets/assets/images/logo.342887cc.png',
        ),
        contains('immutable'),
      );
      expect(
        cacheControlFor(HeaderPolicy.strict, 'flutter_bootstrap.js'),
        contains('no-cache'),
      );
      expect(
        cacheControlFor(HeaderPolicy.strict, 'assets/AssetManifest.bin.json'),
        contains('no-cache'),
      );
      expect(
        cacheControlFor(HeaderPolicy.strict, 'assets/assets/data/config.json'),
        contains('no-cache'),
      );
    });

    test('firebaseRules mirrors fb-config 6-rule stack: roots/manifests revalidate, flutter_build/** and assets/** immutable', () {
      expect(
        cacheControlFor(HeaderPolicy.firebaseRules, 'main.dart.ff283653.js'),
        contains('immutable'),
      );
      expect(
        cacheControlFor(
          HeaderPolicy.firebaseRules,
          'flutter_build/ff283653/main.dart.js_1.part.js',
        ),
        contains('immutable'),
      );
      expect(
        cacheControlFor(
          HeaderPolicy.firebaseRules,
          'flutter_build/aabbccdd/main.dart_module1.wasm',
        ),
        contains('immutable'),
      );
      expect(
        cacheControlFor(HeaderPolicy.firebaseRules, 'flutter_bootstrap.js'),
        'max-age=0, must-revalidate',
      );
      expect(
        cacheControlFor(
          HeaderPolicy.firebaseRules,
          'assets/AssetManifest.bin.json',
        ),
        'max-age=0, must-revalidate',
      );
      expect(
        cacheControlFor(
          HeaderPolicy.firebaseRules,
          'assets/packages/foo/bar.a1b2c3d4.png',
        ),
        contains('immutable'),
      );
    });

    test('heuristic sends no header at all', () {
      expect(cacheControlFor(HeaderPolicy.heuristic, 'index.html'), isNull);
    });

    test('bootstrapCached only revalidates index.html', () {
      expect(
        cacheControlFor(HeaderPolicy.bootstrapCached, 'index.html'),
        contains('no-cache'),
      );
      expect(
        cacheControlFor(HeaderPolicy.bootstrapCached, 'flutter_bootstrap.js'),
        contains('immutable'),
      );
    });
  });

  group('HostingServer', () {
    test(
      'serves, revalidates with 304, and never caches 404s by default',
      () async {
        final host = HostingServer(policy: HeaderPolicy.strict);
        await host.start();
        try {
          host.liveDir.createSync(recursive: true);
          File.fromUri(host.liveDir.uri.resolve('index.html'))
              .writeAsStringSync('<html>v1</html>');
          final first = await http.get(host.baseUri.resolve('index.html'));
          expect(first.statusCode, 200);
          expect(first.headers['cache-control'], contains('no-cache'));
          final etag = first.headers['etag']!;
          final again = await http.get(
            host.baseUri.resolve('index.html'),
            headers: {'if-none-match': etag},
          );
          expect(again.statusCode, 304);
          final missing = await http.get(host.baseUri.resolve('nope.js'));
          expect(missing.statusCode, 404);
          expect(missing.headers['cache-control'], 'no-cache');
          expect(host.log.map((r) => r.status), [200, 304, 404]);
        } finally {
          await host.stop();
        }
      },
    );

    test('guarded spaRewrite rewrites client routes but returns 404 for missing flutter_build/ paths', () async {
      final host = HostingServer(
        policy: HeaderPolicy.firebaseRules,
        spaRewrite: true,
      );
      await host.start();
      try {
        host.liveDir.createSync(recursive: true);
        File.fromUri(host.liveDir.uri.resolve('index.html'))
            .writeAsStringSync('<!DOCTYPE html><html></html>');

        final route = await http.get(host.baseUri.resolve('dashboard/details'));
        expect(route.statusCode, 200);
        expect(route.headers['content-type'], contains('text/html'));

        final missingBuildWasm = await http.get(
          host.baseUri.resolve('flutter_build/00000000/main.dart_module1.wasm'),
        );
        expect(missingBuildWasm.statusCode, 404);
        expect(
          missingBuildWasm.headers['cache-control'],
          'max-age=0, must-revalidate',
        );

        final missingDotlessBuild = await http.get(
          host.baseUri.resolve('flutter_build/00000000/chunk'),
        );
        expect(missingDotlessBuild.statusCode, 404);
      } finally {
        await host.stop();
      }
    });
  });
}
