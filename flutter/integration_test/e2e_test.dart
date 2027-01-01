// Run by e2e.sh, with securl's side in internal/approverapp/e2e.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:pointycastle/export.dart';
import 'package:securl_app/main.dart';
import 'package:securl_app/model.dart';
import 'package:securl_core/securl_core.dart';

/// The real library, with keys that need no finger: nobody is there to show one.
class NoFinger extends SecurlCore {
  final _keys = <String, ECPrivateKey>{};
  String? _stored;
  static final _curve = ECCurve_secp256r1();
  final _random = FortunaRandom()..seed(KeyParameter(Uint8List.fromList(List.generate(32, (i) => i * 7 & 255))));

  @override
  Future<Uint8List> makeKey(String alias) async {
    final g = ECKeyGenerator()..init(ParametersWithRandom(ECKeyGeneratorParameters(_curve), _random));
    final pair = g.generateKeyPair();
    _keys[alias] = pair.privateKey;
    final point = pair.publicKey.Q!.getEncoded(false);
    return Uint8List.fromList([...base64Decode('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE'), ...point.sublist(1)]);
  }

  @override
  Future<Uint8List> sign(String alias, Uint8List digest, String reason) async {
    final s = ECDSASigner()..init(true, ParametersWithRandom(PrivateKeyParameter(_keys[alias]!), _random));
    final sig = s.generateSignature(digest) as ECSignature;
    List<int> number(BigInt n) {
      var h = n.toRadixString(16);
      if (h.length.isOdd) h = '0$h';
      final b = [for (var i = 0; i < h.length; i += 2) int.parse(h.substring(i, i + 2), radix: 16)];
      final v = b.first > 127 ? [0, ...b] : b;
      return [2, v.length, ...v];
    }

    final body = [...number(sig.r), ...number(sig.s)];
    return Uint8List.fromList([48, body.length, ...body]);
  }

  @override
  Future<void> deleteKey(String alias) async => _keys.remove(alias);
  @override
  Future<void> save(String value) async => _stored = value;
  @override
  Future<String?> load(String reason) async => _stored;
  @override
  Future<void> clear() async => _stored = null;
}

const _url = String.fromEnvironment('SECURL_E2E_URL');

/// Use the keys of the device itself. Something outside then has to give the PIN or the face each time (see e2e_test.go).
const _realKeys = bool.fromEnvironment('SECURL_E2E_REAL_KEYS');

Future<Json> state([String query = '']) async {
  final c = HttpClient();
  try {
    final r = await (await c.getUrl(Uri.parse('$_url/e2e/state$query'))).close();
    return jsonDecode(await utf8.decodeStream(r)) as Json;
  } finally {
    c.close();
  }
}

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('pair, approve, wake and reject', (t) async {
    Future<void> until(String what, Future<bool> Function() ok) async {
      for (final end = DateTime.now().add(const Duration(minutes: 2)); DateTime.now().isBefore(end);) {
        await t.pump(const Duration(milliseconds: 200));
        if (await ok()) return;
      }
      final seen = [for (final e in find.byType(Text).evaluate()) (e.widget as Text).data];
      fail('waited too long: $what; on the screen: $seen');
    }

    Future<void> shown(Finder f) => until('$f', () async => f.evaluate().isNotEmpty);
    Future<void> tap(Finder f) async {
      await shown(f);
      await t.ensureVisible(f);
      await t.pump(const Duration(milliseconds: 300));
      await t.tap(f);
      await t.pump(const Duration(milliseconds: 300));
    }

    Future<void> decide(String step, String title, String button) async {
      await until('step $step', () async => (await state())['step'] == step);
      await shown(find.text(title));
      await tap(find.text(title));
      await tap(find.byKey(Key(button)));
      await until('$title is answered', () async => find.text(title).evaluate().isEmpty && find.byKey(Key(button)).evaluate().isEmpty);
    }

    final m = Approver(_realKeys ? const SecurlCore() : NoFinger(), const Duration(seconds: 1));
    await t.pumpWidget(ApproverApp(m));
    // ignore: avoid_print
    print('E2E READY');
    await shown(find.text('Securl'));
    var code = '';
    await until('a pairing code', () async => (code = (await state())['code'] as String).isNotEmpty);
    await tap(find.byKey(const Key('pair-first')));
    await shown(find.byKey(const Key('code')));
    await t.enterText(find.byKey(const Key('code')), code);
    await tap(find.byKey(const Key('use-code')));
    await shown(find.byKey(const Key('digits')));
    await state('?digits=${t.widget<Text>(find.byKey(const Key('digits'))).data!.replaceAll(' ', '')}');
    await tap(find.byKey(const Key('same')));
    await shown(find.text('e2e-computer'));

    await decide('approve', 'Approve an SSH signature', 'approve');
    await decide('wake', 'Unlock the securl vault', 'approve');
    await decide('reject', 'Login request', 'reject');
    // securl has yet to read the answer, and the test ends for it as soon as the app does.
    await until('securl has the last answer', () async => (await state())['step'] == 'end');
    m.pause();
  }, timeout: const Timeout(Duration(minutes: 10)));
}
