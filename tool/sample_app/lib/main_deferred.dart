// Variant entrypoint with multiple deferred imports (`deferred as`), exposing
// `window.__contentHashLoadDeferred(name)` and `window.__contentHashDeferredJson`
// so the harness can trigger `loadLibrary()` on demand (before and after
// overlay or atomic deploys) and verify both JS `.part.js` and Wasm
// `_moduleN.wasm` deferred chunks end-to-end.
import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

import 'deferred_lib.dart' deferred as lazy1;
import 'deferred_lib_two.dart' deferred as lazy2;
import 'main.dart' as base;

@JS('__contentHashDeferredJson')
external set _contentHashDeferredJson(JSString value);

@JS('__contentHashLoadDeferred')
external set _contentHashLoadDeferred(JSFunction value);

final Map<String, Object?> _deferredReport = <String, Object?>{};

void _publishDeferred() {
  _contentHashDeferredJson = jsonEncode(_deferredReport).toJS;
}

Future<void> _loadDeferred(String name) async {
  final sw = Stopwatch()..start();
  try {
    final String greeting;
    if (name == 'lib1') {
      await lazy1.loadLibrary();
      greeting = lazy1.deferredGreeting();
    } else if (name == 'lib2') {
      await lazy2.loadLibrary();
      greeting = lazy2.deferredTwoGreeting();
    } else {
      throw ArgumentError.value(name, 'name', 'expected lib1 or lib2');
    }
    _deferredReport[name] = <String, Object?>{
      'done': true,
      'ok': true,
      'greeting': greeting,
      'ms': sw.elapsedMilliseconds,
    };
  } catch (e) {
    _deferredReport[name] = <String, Object?>{
      'done': true,
      'ok': false,
      'error': '$e',
      'errorType': '${e.runtimeType}',
      'ms': sw.elapsedMilliseconds,
    };
  }
  _publishDeferred();
}

void main() {
  _publishDeferred();
  _contentHashLoadDeferred = ((JSString name) {
    unawaited(_loadDeferred(name.toDart));
  }).toJS;
  base.main();
}
