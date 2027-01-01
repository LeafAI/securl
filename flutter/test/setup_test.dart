import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:securl_app/model.dart';
import 'package:securl_app/setup_page.dart';
import 'package:securl_core/securl_core.dart';

class FakeSetup extends SecurlCore {
  final calls = <Json>[];
  bool denied = false;
  Json events = {};

  @override
  Future<Json> call(String method, [Json args = const {}]) async {
    calls.add({...args, 'method': method});
    switch (method) {
      case 'setup.connect':
        if (denied) throw const SecurlException('ask an administrator', {'ask_admin': true});
        return {'email': 'bot@x', 'channel': 'securl-abc'};
      case 'setup.bot':
        return {'email': 'bot@x', 'channel': 'securl-abc'};
      case 'setup.hosts':
        return {'hosts': ['server', 'old']};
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
    expect(core.calls.first['site'], 'https://org.zulipchat.com');
    expect(core.calls.first['proxy'], 'socks5://127.0.0.1:1080');
    expect(find.textContaining('securl-abc'), findsOneWidget);

    await t.tap(find.byKey(const Key('machine-server')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('machine-old')));
    await t.pumpAndSettle();
    FilledButton start() => t.widget<FilledButton>(find.byKey(const Key('setup-start')));
    expect(start().onPressed, isNull, reason: 'a machine that cannot be done holds everything up');
    await t.tap(find.text('Use another package...').last);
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
      {'host': '', 'package': '', 'proxy': 'socks5://127.0.0.1:1080'},
      {'host': 'server', 'package': '', 'proxy': ''},
      {'host': 'old', 'package': '/x/new.rpm', 'proxy': 'http://10.0.0.1:3128'}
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
}
