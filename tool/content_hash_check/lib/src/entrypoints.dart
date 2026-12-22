// Copyright (c) 2026, Kevin Moore. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

final RegExp _lowerHex8 = RegExp(r'^[0-9a-f]{8}$');
final RegExp _flutterBuildHashedPattern = RegExp(
  r'^flutter_build/[0-9a-f]{8}/[^/]+(?:/[^/]+)*$',
);

/// Whether [path] is inside a Design B `flutter_build/<8-hex>/...` directory.
bool isFlutterBuildHashedPath(String path) =>
    _flutterBuildHashedPattern.hasMatch(path);

/// Returns the 8-character lowercase hex directory hash from a Design B
/// `flutter_build/<8-hex>/...` path, or `null` if [path] is not in that layout.
String? flutterBuildHashOf(String path) {
  if (!isFlutterBuildHashedPath(path)) return null;
  return path.split('/')[1];
}

/// Whether [path] is a compiled `main.dart` entrypoint (unhashed at root,
/// legacy `main.dart.<hex8>.{js,wasm,mjs}` at root, or Design B
/// `flutter_build/<hex8>/main.dart.{js,wasm,mjs}`).
///
/// When [jsOnly] is `true`, only `.js` entrypoints match (excluding `.wasm` and
/// `.mjs`), matching the pre-Flutter 3.38 legacy service worker `CORE` list.
bool isMainEntrypoint(String path, {bool jsOnly = false}) {
  final segments = path.split('/');
  if (segments.length == 3 &&
      segments[0] == 'flutter_build' &&
      _lowerHex8.hasMatch(segments[1])) {
    return switch (segments[2]) {
      'main.dart.js' => true,
      'main.dart.wasm' || 'main.dart.mjs' => !jsOnly,
      _ => false,
    };
  }
  if (segments.length != 1) return false;
  return switch (path.split('.')) {
    ['main', 'dart', 'js'] => true,
    ['main', 'dart', 'wasm' || 'mjs'] => !jsOnly,
    ['main', 'dart', final h, 'js'] => _lowerHex8.hasMatch(h),
    ['main', 'dart', final h, 'wasm' || 'mjs'] =>
      !jsOnly && _lowerHex8.hasMatch(h),
    _ => false,
  };
}
