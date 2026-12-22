import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_web_audit/flutter_web_audit.dart' as fwa;

typedef RequestRecord = fwa.CdpNetworkRecord;
typedef ServiceWorkerVersion = fwa.CdpServiceWorkerVersion;
typedef ParsedScriptRecord = fwa.CdpParsedScript;

const List<String> _chromeEnvVars = <String>[
  'CONTENT_HASH_CHROME',
  'CHROME_EXECUTABLE',
];

/// Resolves a Chromium binary: `$CONTENT_HASH_CHROME`, `$CHROME_EXECUTABLE`,
/// browser caches, or system Chrome.
String resolveChromeBinary() =>
    fwa.resolveChromeBinary(envVars: _chromeEnvVars);

/// A headless Chromium with a persistent profile directory, driven over CDP.
///
/// The profile directory is the unit of "warm cache": launching again with the
/// same directory reuses the HTTP disk cache and any installed service worker,
/// exactly like a returning user.
class ChromeSession {
  ChromeSession._(this._cdp, this.profileDir);

  final fwa.ChromeCdpSession _cdp;
  final Directory profileDir;

  List<RequestRecord> get requests => _cdp.requests;
  List<String> get consoleErrors => _cdp.consoleErrors;
  List<String> get consoleMessages => _cdp.consoleMessages;
  List<String> get logEntries => _cdp.logEntries;
  Map<String, ServiceWorkerVersion> get serviceWorkers =>
      _cdp.serviceWorkersById;
  List<String> get serviceWorkerEvents => _cdp.serviceWorkerEvents;
  List<ParsedScriptRecord> get parsedScripts => _cdp.parsedScripts;

  /// Top-level navigations since the last [resetObservations] (1 = the load
  /// itself; more = the page reloaded itself, e.g. a service worker
  /// calling `client.navigate()`).
  int get navigations => _cdp.navigations;

  static Future<ChromeSession> launch({
    required Directory profileDir,
    bool headless = true,
  }) async {
    final cdp = await fwa.ChromeCdpSession.launch(
      options: fwa.ChromeLaunchOptions(
        userDataDir: profileDir,
        headless: headless,
        noProxyServer: true,
        noSandbox: true,
        envVars: _chromeEnvVars,
      ),
    );
    return ChromeSession._(cdp, profileDir);
  }

  /// Forgets everything observed so far; call before each navigation you
  /// want to attribute evidence to.
  void resetObservations() => _cdp.resetObservations();

  Future<void> navigate(String url) => _cdp.navigate(Uri.parse(url));

  Future<void> reload({bool ignoreCache = false}) =>
      _cdp.reload(ignoreCache: ignoreCache);

  /// Evaluates [expression] in the page and returns its JSON-serializable value.
  Future<Object?> evaluate(String expression) => _cdp.evaluate(expression);

  /// Polls `window.__contentHashJson` (set by the sample app) until it reports
  /// `done: true` or the timeout elapses. Returns null on timeout, which is
  /// itself evidence (blank screen / never booted).
  Future<Map<String, Object?>?> waitForAppReport({
    Duration timeout = const Duration(seconds: 30),
    String? expectedVersion,
  }) async {
    final deadline = DateTime.now().add(timeout);
    Map<String, Object?>? lastDone;
    while (DateTime.now().isBefore(deadline)) {
      try {
        final raw = await evaluate('window.__contentHashJson || null');
        if (raw is String) {
          final report = json.decode(raw) as Map<String, Object?>;
          if (report['done'] == true) {
            lastDone = report;
            if (expectedVersion == null ||
                report['version'] == expectedVersion) {
              return report;
            }
          }
        }
      } catch (_) {
        // Page may be mid-navigation.
      }
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    return lastDone;
  }

  /// Asks the running app to load its lazy asset set (simulates a user
  /// navigating to a screen after a deploy happened underneath them).
  Future<Map<String, Object?>?> triggerLazyLoad({
    Duration timeout = const Duration(seconds: 20),
  }) async {
    await evaluate(
      'window.__contentHashLoadLazy && window.__contentHashLoadLazy()',
    );
    final deadline = DateTime.now().add(timeout);
    while (DateTime.now().isBefore(deadline)) {
      final raw = await evaluate('window.__contentHashJson || null');
      if (raw is String) {
        final report = json.decode(raw) as Map<String, Object?>;
        if (report['lazyDone'] == true) return report;
      }
      await Future<void>.delayed(const Duration(milliseconds: 250));
    }
    return null;
  }

  /// Triggers on-demand `deferred as` library loading in `main_deferred.dart`
  /// (`window.__contentHashLoadDeferred(libName)`) and polls
  /// `window.__contentHashDeferredJson` until that library reports `done: true`.
  Future<Map<String, Object?>?> triggerDeferredLoad(
    String libName, {
    Duration timeout = const Duration(seconds: 20),
  }) async {
    await evaluate(
      'window.__contentHashLoadDeferred && '
      'window.__contentHashLoadDeferred(${json.encode(libName)})',
    );
    final deadline = DateTime.now().add(timeout);
    while (DateTime.now().isBefore(deadline)) {
      final raw = await evaluate('window.__contentHashDeferredJson || null');
      if (raw is String) {
        final report = json.decode(raw) as Map<String, Object?>;
        final entry = report[libName];
        if (entry is Map<String, Object?> && entry['done'] == true) {
          return entry;
        }
      }
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    return null;
  }

  Future<void> setOffline(bool offline) => _cdp.setOffline(offline);

  Future<void> clearBrowserCache() => _cdp.clearBrowserCache();

  /// Lets an in-flight service worker update settle.
  Future<void> settle([Duration d = const Duration(seconds: 2)]) =>
      Future<void>.delayed(d);

  /// Opens a second tab on [url] and returns a session bound to it. The tab
  /// shares this session's profile (cache, service workers).
  Future<ChromeSession> openTab(String url) async {
    final tab = await _cdp.openTab(Uri.parse(url));
    return ChromeSession._(tab, profileDir);
  }

  /// Closes the browser gracefully so the disk cache is flushed for the next
  /// launch on the same profile.
  Future<void> close() => _cdp.close();

  /// Evidence snapshot for reports.
  Map<String, Object?> snapshot() => _cdp.snapshot();
}
