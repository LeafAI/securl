import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:securl_core/securl_core.dart';

typedef Json = Map<String, dynamic>;

/// What a person typed as the address of a proxy, with the usual scheme when they left it out.
String proxyAddress(String s) => s.trim().isEmpty || s.contains('://') ? s.trim() : 'http://${s.trim()}';

/// A computer that this device is paired with. [data] has private keys: it goes to the Go library and to the secure storage only.
class Computer {
  Computer(this.data, this.alias);
  factory Computer.fromJson(Json j) => Computer(j['pairing'] as Json, j['alias'] as String);
  final Json data;
  final String alias;
  int last = 0;
  String? trouble;

  String get host => data['host'] as String? ?? 'computer';
  String get id => data['computer'] as String;
  Json toJson() => {'pairing': data, 'alias': alias};
}

class Field {
  Field(this.j);
  final Json j;
  String get name => j['name'] as String;
  String get label => j['label'] as String? ?? name;
  bool get secret => j['secret'] == true;
  bool get optional => j['optional'] == true;
  bool get check => j['check'] == true;
  String? get requires => j['requires'] as String?;
  String? get unless => j['unless'] as String?;
  String? get image => j['image'] as String?;
}

List<Field> _fields(dynamic v) => [for (final f in v as List? ?? []) Field(f as Json)];

class Choice {
  Choice(this.j);
  final Json j;
  String get value => j['value'] as String;
  String get label => j['label'] as String;
  String? get warning => j['warning'] as String?;
  List<Field> get fields => _fields(j['fields']);
}

class Request {
  Request(this.computer, this.j);
  final Computer computer;
  final Json j;
  String get id => j['id'] as String;
  String get title => j['title'] as String? ?? 'Request';
  String? text(String key) {
    final v = j[key] as String?;
    return v == null || v.isEmpty ? null : v;
  }

  DateTime get created => DateTime.fromMillisecondsSinceEpoch((j['created'] as int) * 1000);
  DateTime get expires => DateTime.fromMillisecondsSinceEpoch((j['expires'] as int) * 1000);
  bool get expired => !DateTime.now().isBefore(expires);
  List<Field> get fields => _fields(j['fields']);
  List<Choice> get choices => [for (final c in j['choices'] as List? ?? []) Choice(c as Json)];

  /// The address to open in a browser, if it is https and at the host that securl named.
  Uri? get open {
    final u = Uri.tryParse(text('open') ?? '');
    return u != null && u.scheme == 'https' && u.userInfo.isEmpty && u.host.isNotEmpty && u.authority == text('open_host') ? u : null;
  }
}

/// Everything the screens show. Private keys are in memory only while the app is unlocked.
class Approver extends ChangeNotifier {
  Approver([this.core = const SecurlCore(), this.every = const Duration(seconds: 3)]);
  final SecurlCore core;
  final Duration every;

  bool unlocked = false;
  bool loading = true;
  bool software = false;
  String? error;
  List<Computer> computers = [];

  /// How this device reaches the channel; empty: directly. It can hold a password, so it is kept with the keys.
  String proxy = '';

  /// A setup is going on in the terminal windows, so the app must not lock itself meanwhile, which would stop it.
  bool settingUp = false;
  final Map<String, Request> _requests = {};
  final Set<String> _over = {};
  Timer? _timer;
  bool _reading = false;

  List<Request> get waiting => _sorted((r) => !r.expired);
  List<Request> get missed => _sorted((r) => r.expired);
  List<Request> _sorted(bool Function(Request) f) =>
      _requests.values.where(f).toList()..sort((a, b) => b.created.compareTo(a.created));
  bool isOpen(Request r) => _requests.containsKey(r.id) && !r.expired;

  Future<void> unlock() async {
    loading = true;
    error = null;
    notifyListeners();
    try {
      software = await core.protection() == 'software';
      final s = await core.load('Show the requests of your computers');
      final was = s == null ? const <String, dynamic>{} : jsonDecode(s);
      final kept = was is List ? {'computers': was} : was as Json; // the first builds kept the list alone
      computers = [for (final c in kept['computers'] as List? ?? []) Computer.fromJson(c as Json)];
      proxy = kept['proxy'] as String? ?? '';
      unlocked = true;
      resume();
    } catch (e) {
      error = describe(e);
    }
    loading = false;
    notifyListeners();
  }

  void lock() {
    pause();
    unlocked = false;
    loading = false;
    computers = [];
    proxy = '';
    _requests.clear();
    _over.clear();
    notifyListeners();
  }

  Future<void> _save() => computers.isEmpty && proxy.isEmpty ? core.clear() : core.save(jsonEncode({'computers': computers, 'proxy': proxy}));

  /// Uses and keeps another proxy. An address that cannot be one is refused, and the old one stays.
  Future<void> useProxy(String address) async {
    final next = proxyAddress(address);
    await core.call('proxy', {'proxy': next});
    final old = proxy;
    proxy = next;
    try {
      await _save();
    } catch (_) {
      proxy = old;
      rethrow;
    }
    notifyListeners();
    await refresh();
  }

  void resume() {
    if (!unlocked) return;
    _timer?.cancel();
    _timer = Timer.periodic(every, (_) => refresh());
    refresh();
  }

  void pause() => _timer?.cancel();

  Future<void> refresh() async {
    if (_reading || !unlocked) return;
    _reading = true;
    try {
      await Future.wait([for (final c in computers) _read(c)]);
    } finally {
      _reading = false;
    }
    notifyListeners();
  }

  Future<void> _read(Computer c) async {
    try {
      final out = await core.call('read', {'pairing': c.data, 'after': c.last, 'proxy': proxy});
      if (!computers.contains(c)) return;
      for (final id in out['done'] as List? ?? []) {
        _over.add(id as String);
        _requests.remove(id);
      }
      for (final j in out['requests'] as List? ?? []) {
        final r = Request(c, j as Json);
        if (!_over.contains(r.id)) _requests[r.id] = r;
      }
      c.last = out['last'] as int? ?? c.last;
      c.trouble = null;
    } catch (e) {
      c.trouble = describe(e);
    }
  }

  Future<void> answer(Request r, Json answer) async {
    final yes = answer['action'] == 'submit';
    final held = await core.call('answer', {'pairing': r.computer.data, 'request': r.j, 'answer': answer, 'proxy': proxy});
    final sig = await core.sign(r.computer.alias, base64Decode(held['digest'] as String), '${yes ? 'Approve' : 'Reject'}: ${r.title}');
    await core.call('send', {'handle': held['handle'], 'signature': base64Encode(sig)});
    _over.add(r.id);
    _requests.remove(r.id);
    notifyListeners();
  }

  /// Starts pairing and returns what [finishPairing] needs.
  Future<Pairing> pair(String code, String name) async {
    final alias = 'device-${DateTime.now().microsecondsSinceEpoch}';
    final pub = await core.makeKey(alias);
    try {
      final held = await core.call('pair', {'code': code, 'name': name, 'sign': base64Encode(pub), 'proxy': proxy});
      final sig = await core.sign(alias, base64Decode(held['digest'] as String), 'Pair this device');
      await core.call('send', {'handle': held['handle'], 'signature': base64Encode(sig)});
      return Pairing(alias, held['handle'] as String);
    } catch (_) {
      await core.deleteKey(alias);
      rethrow;
    }
  }

  /// Waits for the digits that both screens show.
  Future<String> digits(Pairing p) async {
    final end = DateTime.now().add(const Duration(minutes: 5));
    while (!p.stopped && DateTime.now().isBefore(end)) {
      final out = await core.call('paired', {'handle': p.handle});
      if (out['digits'] != null) {
        p.computers = [for (final c in out['pairings'] as List) Computer(c as Json, p.alias)];
        return out['digits'] as String;
      }
      await Future<void>.delayed(const Duration(seconds: 1));
    }
    throw const SecurlException('The computer did not answer. Make a new code and try again.');
  }

  Future<void> keep(Pairing p) async {
    // A computer that is paired again replaces what was there.
    final ids = {for (final c in p.computers) c.id};
    final old = [for (final c in computers) if (ids.contains(c.id)) c];
    computers = [for (final c in computers) if (!ids.contains(c.id)) c, ...p.computers];
    await _save();
    await _dropKeys(old);
    resume();
    notifyListeners();
  }

  Future<void> drop(Pairing p) async {
    p.stopped = true;
    await core.deleteKey(p.alias);
  }

  Future<void> forget(Computer c) async {
    computers = [for (final x in computers) if (x != c) x];
    _requests.removeWhere((_, r) => r.computer == c);
    await _save();
    await _dropKeys([c]);
    notifyListeners();
  }

  /// Computers that were paired with one code share a key, which goes with the last of them.
  Future<void> _dropKeys(List<Computer> gone) async {
    for (final a in {for (final c in gone) c.alias}) {
      if (!computers.any((c) => c.alias == a)) await core.deleteKey(a);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }
}

class Pairing {
  Pairing(this.alias, this.handle);
  final String alias, handle;
  List<Computer> computers = [];
  bool stopped = false;
}

String describe(Object e) => switch (e) {
      SecurlException(:final message) => message,
      PlatformException(:final message) => message ?? e.toString(),
      _ => e.toString(),
    };
