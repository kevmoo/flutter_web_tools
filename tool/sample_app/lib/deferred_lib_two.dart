/// Second deferred library loaded on demand from `main_deferred.dart` so
/// overlay and atomic-purge deploys can verify a deferred chunk fetched after
/// a deploy happened underneath an already-open tab.
const String _deferredTwoVersion = String.fromEnvironment(
  'APP_VERSION',
  defaultValue: 'dev',
);

final class _DeferredPayloadTwo {
  const _DeferredPayloadTwo(this.prefix, this.version);

  final String prefix;
  final String version;

  @pragma('wasm:never-inline')
  @pragma('dart2js:noInline')
  String format() {
    final buffer = StringBuffer()
      ..write(prefix)
      ..write(' (')
      ..write(version)
      ..write(')');
    return buffer.toString();
  }
}

/// Returns a version-stamped payload from the second deferred library.
@pragma('wasm:never-inline')
@pragma('dart2js:noInline')
String deferredTwoGreeting() => const _DeferredPayloadTwo(
  'hello from deferred_lib_two',
  _deferredTwoVersion,
).format();
