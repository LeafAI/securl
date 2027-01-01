import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:securl_app/main.dart';
import 'package:securl_app/model.dart';
import 'package:securl_core/securl_core.dart';

/// The library and the secure storage, without a device.
class FakeCore extends SecurlCore {
  FakeCore({this.stored});
  String? stored;
  bool refuse = false;
  final sent = <Json>[];
  List<Json> requests = [];
  List<String> done = [];
  final keys = <String>{};
  final proxies = <String, dynamic>{};

  @override
  Future<String> protection() async => 'hardware';
  @override
  Future<String?> load(String reason) async => stored;
  @override
  Future<void> save(String value) async => stored = value;
  @override
  Future<void> clear() async => stored = null;
  @override
  Future<Uint8List> makeKey(String alias) async {
    keys.add(alias);
    return Uint8List(4);
  }

  @override
  Future<void> deleteKey(String alias) async => keys.remove(alias);
  @override
  Future<Uint8List> sign(String alias, Uint8List digest, String reason) async {
    if (refuse) throw const SecurlException('You did not confirm.');
    return Uint8List(8);
  }

  @override
  Future<Json> call(String method, [Json args = const {}]) async {
    proxies[method] = args['proxy'];
    switch (method) {
      case 'proxy':
        if (args['proxy'] == 'http://bad') throw const SecurlException('give an address');
      case 'read':
        return {'requests': requests, 'done': done, 'last': 1};
      case 'answer':
        sent.add(args['answer'] as Json);
        return {'handle': '1', 'digest': base64Encode(Uint8List(32))};
      case 'pair':
        return {'handle': '2', 'digest': base64Encode(Uint8List(32))};
      case 'paired':
        return {'digits': '123456', 'pairings': [{'host': 'laptop', 'computer': 'QQ=='}, {'host': 'server', 'computer': 'Qg=='}]};
    }
    return {};
  }
}

Json request(String id, {int minutes = 5, Json more = const {}}) => {
      'id': id,
      'title': 'Login request',
      'site': 'https://gitlab.corp.example',
      'created': DateTime.now().millisecondsSinceEpoch ~/ 1000,
      'expires': DateTime.now().add(Duration(minutes: minutes)).millisecondsSinceEpoch ~/ 1000,
      ...more,
    };

late Approver _model;

/// A test of the screens. The timer that looks for requests is stopped before the end, which the test framework insists on.
void screens(String name, Future<void> Function(WidgetTester) body) => testWidgets(name, (t) async {
      await body(t);
      _model.pause();
    });

Future<Approver> open(WidgetTester t, FakeCore core) async {
  await t.binding.setSurfaceSize(const Size(500, 1600));
  final m = Approver(core, const Duration(seconds: 1));
  _model = m;
  await t.pumpWidget(ApproverApp(m));
  await t.pumpAndSettle();
  return m;
}

final paired = jsonEncode({
  'computers': [
    {'alias': 'device-1', 'pairing': {'host': 'laptop', 'computer': 'QQ=='}}
  ]
});

void main() {
  screens('pairing shows the digits and keeps the computer', (t) async {
    final core = FakeCore();
    await open(t, core);
    await t.tap(find.byKey(const Key('pair-first')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('code')), 'securl-pair:x');
    await t.tap(find.byKey(const Key('use-code')));
    await t.pumpAndSettle();
    expect(find.text('123 456'), findsOneWidget);
    expect(core.stored, isNull, reason: 'nothing is kept before the person compared the digits');
    await t.tap(find.byKey(const Key('same')));
    await t.pumpAndSettle();
    expect(core.stored, contains('laptop'));
    expect(find.text('laptop'), findsOneWidget);
    expect(find.text('server'), findsOneWidget);
    for (final left in [1, 0]) {
      await t.tap(find.byTooltip('Forget').first);
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('confirm')));
      await t.pumpAndSettle();
      expect(core.keys.length, left, reason: 'the two computers share a key');
    }
  });

  screens('a pairing that is cancelled leaves no key', (t) async {
    final core = FakeCore();
    await open(t, core);
    await t.tap(find.byKey(const Key('pair-first')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('code')), 'securl-pair:x');
    await t.tap(find.byKey(const Key('use-code')));
    await t.pumpAndSettle();
    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();
    expect(core.keys, isEmpty);
    expect(core.stored, isNull);
  });

  screens('a login is filled in and sent once', (t) async {
    final core = FakeCore(stored: paired)
      ..requests = [
        request('a', more: {
          'fields': [
            {'name': 'username', 'label': 'Username'},
            {'name': 'password', 'label': 'Password', 'secret': true},
            {'name': 'remember', 'label': 'Remember', 'check': true, 'optional': true},
            {'name': 'totp_secret', 'label': 'TOTP', 'secret': true, 'requires': 'remember'},
          ]
        }),
        request('old', minutes: -1),
      ];
    await open(t, core);
    expect(find.text('Missed'), findsOneWidget);
    expect(find.byKey(const Key('request-old')), findsNothing);
    await t.tap(find.byKey(const Key('request-a')));
    await t.pumpAndSettle();
    expect(find.byKey(const Key('field-totp_secret')), findsNothing);
    await t.tap(find.byKey(const Key('approve')));
    await t.pumpAndSettle();
    expect(find.textContaining('Please fill in'), findsOneWidget);
    expect(core.sent, isEmpty);
    await t.enterText(find.byKey(const Key('field-username')), 'alice');
    await t.enterText(find.byKey(const Key('field-password')), 'pw');
    core.refuse = true;
    await t.tap(find.byKey(const Key('approve')));
    await t.pumpAndSettle();
    expect(find.text('You did not confirm.'), findsOneWidget);
    core.refuse = false;
    await t.tap(find.byKey(const Key('approve')));
    await t.pumpAndSettle();
    expect(core.sent.last, {
      'action': 'submit',
      'fields': {'username': 'alice', 'password': 'pw', 'remember': 'no'}
    });
    await t.pump(const Duration(seconds: 2));
    expect(find.byKey(const Key('request-a')), findsNothing, reason: 'the channel still has it, but it was answered');
  });

  screens('a request that another device answered cannot be answered', (t) async {
    final core = FakeCore(stored: paired)..requests = [request('a')];
    await open(t, core);
    await t.tap(find.byKey(const Key('request-a')));
    await t.pumpAndSettle();
    core.done = ['a'];
    await t.pump(const Duration(seconds: 2));
    await t.pumpAndSettle();
    expect(find.textContaining('This request is over'), findsOneWidget);
    expect(t.widget<OutlinedButton>(find.byKey(const Key('reject'))).onPressed, isNull);
  });

  screens('a dangerous choice is confirmed first', (t) async {
    final core = FakeCore(stored: paired)
      ..requests = [
        request('a', more: {
          'choices': [
            {'value': 'APPROVE', 'label': 'Approve this site'},
            {'value': 'FORGET', 'label': 'Forget the saved login', 'warning': 'It is deleted.'},
          ]
        })
      ];
    await open(t, core);
    await t.tap(find.byKey(const Key('request-a')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('choice-FORGET')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('approve')));
    await t.pumpAndSettle();
    expect(find.text('It is deleted.'), findsOneWidget);
    expect(core.sent, isEmpty);
    await t.tap(find.byKey(const Key('confirm')));
    await t.pumpAndSettle();
    expect(core.sent.single['choice'], 'FORGET');
  });

  test('an address is opened only at the host that securl named', () {
    final c = Computer({'host': 'x', 'computer': ''}, 'a');
    Uri? at(String open, String host) => Request(c, {'id': '1', 'open': open, 'open_host': host}).open;
    expect(at('https://idp.example/a', 'idp.example'), isNotNull);
    for (final bad in ['https://evil.example/a', 'http://idp.example/a', 'https://idp.example@evil.example/', 'javascript:alert(1)', '']) {
      expect(at(bad, 'idp.example'), isNull, reason: bad);
    }
  });

  screens('a proxy is used for everything, kept and taken away again', (t) async {
    final core = FakeCore();
    await open(t, core);
    Future<void> set(String address) async {
      await t.tap(find.byKey(const Key('proxy')));
      await t.pumpAndSettle();
      await t.enterText(find.byKey(const Key('proxy-address')), address);
      await t.tap(find.byKey(const Key('proxy-save')));
      await t.pumpAndSettle();
    }

    await set('bad');
    expect(find.text('give an address'), findsOneWidget);
    expect(core.stored, isNull);
    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();

    await set('10.0.0.5:1080');
    expect(core.stored, contains('http://10.0.0.5:1080'));
    await t.tap(find.byKey(const Key('pair-first')));
    await t.pumpAndSettle();
    await t.enterText(find.byKey(const Key('code')), 'securl-pair:x');
    await t.tap(find.byKey(const Key('use-code')));
    await t.pumpAndSettle();
    await t.tap(find.byKey(const Key('same')));
    await t.pumpAndSettle();
    expect(core.proxies['pair'], 'http://10.0.0.5:1080');
    expect(core.proxies['read'], 'http://10.0.0.5:1080');

    _model.lock();
    expect(_model.proxy, isEmpty);
    await _model.unlock();
    await t.pumpAndSettle();
    expect(_model.proxy, 'http://10.0.0.5:1080');
    expect(find.text('laptop'), findsOneWidget);
    await set('');
    expect(core.stored, isNot(contains('10.0.0.5')));
    expect(core.proxies['read'], '');
  });

  screens('what the first builds kept is still read', (t) async {
    await open(t, FakeCore(stored: jsonEncode((jsonDecode(paired) as Json)['computers'])));
    expect(find.text('laptop'), findsOneWidget);
  });
}
