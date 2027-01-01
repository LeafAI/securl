import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:securl_app/model.dart';
import 'package:securl_app/setup_page.dart';
import 'package:securl_core/securl_core.dart';

class FakeSetup extends SecurlCore {
  final calls = <Json>[];
  bool denied = false;
  Json own = {};
  Json events = {};

  @override
  Future<Json> call(String method, [Json args = const {}]) async {
    calls.add({...args, 'method': method});
    switch (method) {
      case 'setup.own':
        return own;
      case 'setup.connect':
        if (denied) throw const SecurlException('ask an administrator', {'ask_admin': true});
        return {'email': 'bot@x', 'channel': 'securl-abc'};
      case 'setup.bot':
        return {'email': 'bot@x', 'channel': 'securl-abc'};
      case 'setup.hosts':
        return {'hosts': ['server', 'old']};
      case 'setup.packages':
        return {'packages': ['/home/me/securl-2.rpm', '/home/me/securl-1.rpm']};
      case 'setup.probe':
        if (args['host'] == 'old' && args['package'] == '') throw const SecurlException('choose a newer rpm file for it');
        return {'plan': ['put securl in ~/.local/bin']};
      case 'setup.events':
        final e = events;
        events = {'running': e['running'] ?? false};
        if (e['error'] != null) throw SecurlException(e['error'] as String, e);
        return e;
    }
    return {};
  }
}

Future<void> open(WidgetTester t, FakeSetup core) async {
  await t.binding.setSurfaceSize(const Size(800, 1800));
  await t.pumpWidget(MaterialApp(home: SetupPage(core, pick: () async => '/x/new.rpm')));
  await t.pumpAndSettle();
}

Future<void> connect(WidgetTester t) async {
  await t.enterText(find.byKey(const Key('setup-site')), 'org.zulipchat.com');
  await t.enterText(find.byKey(const Key('setup-email')), 'me@x');
  await t.enterText(find.byKey(const Key('setup-password')), 'secret');
  await t.tap(find.byKey(const Key('setup-connect')));
  await t.pumpAndSettle();
}

void main() {
  testWidgets('from Zulip to the last machine', (t) async {
    final core = FakeSetup();
    await open(t, core);
    await t.enterText(find.byKey(const Key('setup-proxy')), 'socks5://127.0.0.1:1080');
    await connect(t);
    expect(core.calls[1]['site'], 'https://org.zulipchat.com');
    expect(core.calls[1]['proxy'], 'socks5://127.0.0.1:1080');
    expect(find.textContaining('securl-abc'), findsOneWidget);

    await t.tap(find.byKey(const Key('machine-server')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('machine-old')));
    await t.pumpAndSettle();
    FilledButton start() => t.widget<FilledButton>(find.byKey(const Key('setup-start')));
    expect(start().onPressed, isNull, reason: 'a machine that cannot be done holds everything up');
    await t.tap(find.text('Package on this computer...').last);
    await t.pumpAndSettle();
    expect(start().onPressed, isNotNull);
    await t.enterText(find.byKey(const Key('machine-proxy-old')), '10.0.0.1:3128');

    final png = base64Encode(base64Decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='));
    core.events = {'running': true, 'picture': png, 'events': [{'step': 'window'}, {'step': 'ready', 'host': 'server'}, {'step': 'code'}]};
    await t.tap(find.byKey(const Key('setup-start')));
    await t.pump();
    await t.pump(const Duration(seconds: 1));
    expect(core.calls.firstWhere((c) => c['method'] == 'setup.start')['machines'],
        [
      {'host': '', 'package': '', 'remote': false, 'proxy': 'socks5://127.0.0.1:1080'},
      {'host': 'server', 'package': '', 'remote': false, 'proxy': ''},
      {'host': 'old', 'package': '/x/new.rpm', 'remote': false, 'proxy': 'http://10.0.0.1:3128'}
    ]);
    expect(find.byKey(const Key('setup-code')), findsOneWidget);
    core.events = {'running': true, 'events': [{'step': 'digits', 'text': '123456'}]};
    await t.pump(const Duration(seconds: 1));
    expect(find.text('123 456'), findsOneWidget);
    expect(find.byKey(const Key('setup-code')), findsNothing, reason: 'the code holds the key of the bot');
    core.events = {'running': false, 'events': [{'step': 'done', 'host': 'server'}]};
    await t.pump(const Duration(seconds: 1));
    await t.pump();
    expect(find.text('securl is ready'), findsOneWidget);
  });

  testWidgets('a bot that an administrator made', (t) async {
    final core = FakeSetup()..denied = true;
    await open(t, core);
    await connect(t);
    expect(find.byKey(const Key('setup-key')), findsOneWidget);
    await t.enterText(find.byKey(const Key('setup-key')), 'k');
    await t.tap(find.byKey(const Key('setup-connect')));
    await t.pumpAndSettle();
    expect(find.textContaining('2. Your machines'), findsOneWidget);
  });

  testWidgets('a setup that failed says why and can be tried again', (t) async {
    final core = FakeSetup();
    await open(t, core);
    await connect(t);
    core.events = {'running': false, 'error': 'the digits were not confirmed'};
    await t.tap(find.byKey(const Key('setup-start')));
    await t.pump();
    await t.pump(const Duration(seconds: 1));
    await t.pump();
    expect(find.text('the digits were not confirmed'), findsOneWidget);
    await t.tap(find.byKey(const Key('setup-again')));
    await t.pump();
    expect(find.byKey(const Key('setup-start')), findsOneWidget);
  });

  testWidgets('a computer that is set up adds a machine without an account', (t) async {
    final core = FakeSetup()..own = {'site': 'https://org.zulipchat.com', 'email': 'mine@x'};
    await open(t, core);
    expect(find.byKey(const Key('setup-password')), findsNothing);
    expect(find.textContaining('mine@x'), findsOneWidget);
    await t.tap(find.byKey(const Key('machine-server')));
    await t.pumpAndSettle();
    expect(find.text('Add server'), findsOneWidget);
    core.events = {'running': false};
    await t.tap(find.byKey(const Key('setup-start')));
    await t.pump();
    await t.pump(const Duration(seconds: 1));
    final start = core.calls.firstWhere((c) => c['method'] == 'setup.start');
    expect(start['own'], true);
    expect([for (final m in start['machines'] as List) (m as Json)['host']], ['', 'server']);
    expect(core.calls.where((c) => c['method'] == 'setup.connect'), isEmpty);
  });

  testWidgets('another bot can be chosen on a computer that is set up', (t) async {
    final core = FakeSetup()..own = {'site': 'https://org.zulipchat.com', 'email': 'mine@x'};
    await open(t, core);
    await t.tap(find.byKey(const Key('setup-other-bot')));
    await t.pumpAndSettle();
    await connect(t);
    core.events = {'running': false};
    await t.tap(find.byKey(const Key('setup-start')));
    await t.pump();
    await t.pump(const Duration(seconds: 1));
    expect(core.calls.firstWhere((c) => c['method'] == 'setup.start')['own'], false);
  });

  testWidgets('a package that is on the machine already', (t) async {
    final core = FakeSetup()..own = {'site': 'https://org.zulipchat.com', 'email': 'mine@x'};
    await open(t, core);
    await t.tap(find.byKey(const Key('machine-old')));
    await t.pumpAndSettle();
    Json last() => core.calls.lastWhere((c) => c['method'] == 'setup.probe');
    await t.tap(find.byKey(const Key('remote-package-old')));
    await t.pumpAndSettle();
    await t.tap(find.text('/home/me/securl-2.rpm'));
    await t.pumpAndSettle();
    expect([last()['package'], last()['remote']], ['/home/me/securl-2.rpm', true]);
    expect(find.text('Package: securl-2.rpm, on old'), findsOneWidget);

    await t.tap(find.byKey(const Key('remote-package-old')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('remote-path')), '~/b/securl.rpm');
    await t.tap(find.byKey(const Key('remote-use')));
    await t.pumpAndSettle();
    expect([last()['package'], last()['remote']], ['~/b/securl.rpm', true]);

    await t.tap(find.text('Package on this computer...'));
    await t.pumpAndSettle();
    expect([last()['package'], last()['remote']], ['/x/new.rpm', false]);
  });

  testWidgets('this computer is paired by the setup, and keeps its keys once the digits were confirmed', (t) async {
    for (final confirmed in [true, false]) {
      final core = PairingSetup()..own = {'site': 'https://org.zulipchat.com', 'email': 'mine@x'};
      final a = Approver(core, const Duration(hours: 1))..unlocked = true;
      await t.binding.setSurfaceSize(const Size(800, 1800));
      await t.pumpWidget(MaterialApp(key: UniqueKey(), home: SetupPage(core, approver: a)));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('on-phone')));
      await t.pumpAndSettle();
      expect(find.text('Pair this Mac'), findsOneWidget);
      core.events = {'running': true, 'events': [{'step': 'appcode', 'text': 'securl-pair:x'}]};
      await t.tap(find.byKey(const Key('setup-start')));
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      await t.pump();
      expect(core.calls.firstWhere((c) => c['method'] == 'setup.start')['rounds'], ['app']);
      expect(find.text('654 321'), findsOneWidget);
      expect(a.computers, isEmpty, reason: 'nothing is kept before the person compared the digits');
      if (confirmed) {
        core.events = {'running': true, 'events': [{'step': 'paired'}]};
        core.waiting = true;
        await t.pump(const Duration(seconds: 1));
        await t.pump();
        await a.refresh();
        await t.pump();
        await t.tap(find.byKey(const Key('setup-request-t1')));
        await t.pumpAndSettle();
        expect(find.byKey(const Key('approve')), findsOneWidget, reason: 'the test request is answered without leaving the setup');
        await t.pageBack();
        await t.pumpAndSettle();
      }
      core.events = {'running': false, 'events': []};
      await t.pump(const Duration(seconds: 1));
      await t.pump();
      expect(a.computers.length, confirmed ? 1 : 0);
      expect(core.keys.length, confirmed ? 1 : 0);
      expect(a.settingUp, isFalse);
      a.pause();
    }
  });
}

class PairingSetup extends FakeSetup {
  final keys = <String>{};
  bool waiting = false;
  @override
  Future<String> protection() async => 'hardware';
  @override
  Future<Uint8List> makeKey(String alias) async {
    keys.add(alias);
    return Uint8List(4);
  }

  @override
  Future<void> deleteKey(String alias) async => keys.remove(alias);
  @override
  Future<Uint8List> sign(String alias, Uint8List digest, String reason) async => Uint8List(8);
  @override
  Future<void> save(String value) async {}
  @override
  Future<void> clear() async {}
  @override
  Future<Json> call(String method, [Json args = const {}]) async => switch (method) {
        'pair' => {'handle': '1', 'digest': base64Encode(Uint8List(32))},
        'paired' => {'digits': '654321', 'pairings': [{'host': 'laptop', 'computer': 'QQ=='}]},
        'send' => <String, dynamic>{},
        'read' => {
            'requests': [
              if (waiting) {'id': 't1', 'title': 'Test of laptop', 'created': DateTime.now().millisecondsSinceEpoch ~/ 1000, 'expires': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 600}
            ]
          },
        _ => await super.call(method, args),
      };
}
