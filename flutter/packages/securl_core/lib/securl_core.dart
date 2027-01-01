import 'dart:convert';

import 'package:flutter/services.dart';

/// The Go library of securl, and keys that the device protects.
class SecurlCore {
  const SecurlCore();

  static const _channel = MethodChannel('securl_core');

  /// Runs a method of the Go library (package approverapp).
  Future<Map<String, dynamic>> call(String method, [Map<String, dynamic> args = const {}]) async {
    final out = await _channel.invokeMethod<String>('call', {'json': jsonEncode({...args, 'method': method})});
    final reply = jsonDecode(out!) as Map<String, dynamic>;
    if (reply['error'] != null) throw SecurlException(reply['error'] as String, reply);
    return reply;
  }

  /// "hardware", or "software" on a simulator or an emulator.
  Future<String> protection() async => (await _channel.invokeMethod<String>('protection'))!;

  /// Makes a P-256 key that signs only when the person confirms, and returns its public key.
  Future<Uint8List> makeKey(String alias) async => (await _channel.invokeMethod<Uint8List>('makeKey', {'alias': alias}))!;

  Future<Uint8List> sign(String alias, Uint8List digest, String reason) async =>
      (await _channel.invokeMethod<Uint8List>('sign', {'alias': alias, 'digest': digest, 'reason': reason}))!;

  Future<void> deleteKey(String alias) => _channel.invokeMethod('deleteKey', {'alias': alias});

  /// Keeps one secret text; only [load] asks the person.
  Future<void> save(String value) => _channel.invokeMethod('save', {'value': value});

  Future<String?> load(String reason) => _channel.invokeMethod<String>('load', {'reason': reason});

  Future<void> clear() => _channel.invokeMethod('clear');
}

class SecurlException implements Exception {
  const SecurlException(this.message, [this.more = const {}]);
  final String message;

  /// The rest of the answer.
  final Map<String, dynamic> more;
  @override
  String toString() => message;
}
