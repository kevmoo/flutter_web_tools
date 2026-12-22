/// Loaded via `deferred as` from `main_deferred.dart`.
const String _deferredVersion = String.fromEnvironment(
  'APP_VERSION',
  defaultValue: 'dev',
);

final class _DeferredPayloadOne {
  const _DeferredPayloadOne(this.prefix, this.version);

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

/// Returns a version-stamped payload from the first deferred library.
@pragma('wasm:never-inline')
@pragma('dart2js:noInline')
String deferredGreeting() => const _DeferredPayloadOne(
  'hello from deferred_lib',
  _deferredVersion,
).format();
