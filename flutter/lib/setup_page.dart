import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:securl_core/securl_core.dart';
import 'package:url_launcher/url_launcher.dart';

import 'main.dart';
import 'model.dart';
import 'remote_package.dart';
import 'request_page.dart';

/// Only a Mac can set machines up for now.
bool get canSetUp => Platform.isMacOS;

/// Asks the person for a file. Null when they chose none.
typedef PickFile = Future<String?> Function();

Future<String?> pickPackage() => const MethodChannel('securl/files').invokeMethod<String>('package');

class Machine {
  Machine(this.host);
  final String host; // '' is this computer
  final proxy = TextEditingController();
  String? package, trouble;
  bool remote = false; // the package is a file of that machine
  List<String>? plan;
  bool looking = false;
  String get name => host.isEmpty ? 'This computer' : host;
  bool get ready => host.isEmpty || plan != null;
}

/// Zulip, then the machines, then their terminal windows and the phone.
class SetupPage extends StatefulWidget {
  const SetupPage(this.core, {this.pick = pickPackage, this.every = const Duration(milliseconds: 700), this.proxy = '', this.keepProxy, this.approver, super.key});
  final SecurlCore core;
  final PickFile pick;
  final Duration every;

  /// The proxy of the app, and what keeps another one once it has worked.
  final String proxy;
  final Future<void> Function(String)? keepProxy;

  /// What pairs this computer too, when the person wants to approve on it.
  final Approver? approver;
  @override
  State<SetupPage> createState() => _SetupPageState();
}

enum _Step { zulip, machines, run }

class _SetupPageState extends State<SetupPage> {
  var _step = _Step.zulip;
  bool _busy = false, _ownBot = false;

  /// What this computer is set up with already, and whether the other machines get the same.
  String _mySite = '', _myBot = '';
  bool _mine = false;
  String? _error;

  final _text = <String, TextEditingController>{};
  TextEditingController _field(String n) => _text.putIfAbsent(n, TextEditingController.new);

  String _channel = '', _bot = '';
  List<String> _hosts = [];
  final _machines = [Machine('')];

  Timer? _timer;
  final _said = <Json>[];
  Uint8List? _code;
  String? _digits;
  bool _running = false, _started = false;

  bool _onPhone = true;
  late bool _onThis = widget.approver?.computers.isEmpty ?? false;
  Future<Pairing?>? _pairing;
  bool _paired = false;
  String? _myDigits;

  bool get _finished => _started && !_running && _error == null;

  @override
  void initState() {
    super.initState();
    _field('proxy').text = widget.proxy;
    _try(() async {
      final out = await widget.core.call('setup.own');
      _mySite = out['site'] as String? ?? '';
      _myBot = out['email'] as String? ?? '';
      if (_mySite.isNotEmpty) await _useMine();
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    for (final m in _machines) {
      m.proxy.dispose();
    }
    if (_running) widget.core.call('setup.stop');
    widget.approver?.settingUp = false;
    for (final c in _text.values) {
      c.clear();
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _try(Future<void> Function() fn) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await fn();
    } catch (e) {
      _error = describe(e);
    }
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _useMine() async {
    await _findHosts();
    _mine = true;
    _step = _Step.machines;
  }

  Future<void> _findHosts() async =>
      _hosts = [for (final h in (await widget.core.call('setup.hosts'))['hosts'] as List? ?? []) h as String];

  Future<void> _connect() => _try(() async {
        String v(String n) => _field(n).text.trim();
        var site = v('site');
        if (!site.contains('://')) site = 'https://$site';
        final proxy = proxyAddress(v('proxy'));
        final Json out;
        if (_ownBot) {
          out = await widget.core.call('setup.bot',
              {'site': site, 'email': v('bot'), 'key': v('key'), 'user_id': int.tryParse(v('user')) ?? 0, 'channel': v('channel'), 'proxy': proxy});
          _field('key').clear();
        } else {
          final password = _field('password').text;
          _field('password').clear();
          try {
            out = await widget.core.call('setup.connect', {'site': site, 'email': v('email'), 'password': password, 'proxy': proxy});
          } on SecurlException catch (e) {
            if (e.more['ask_admin'] == true) setState(() => _ownBot = true);
            rethrow;
          }
        }
        if (proxy != widget.proxy) await widget.keepProxy?.call(proxy);
        _machines.first.proxy.text = proxy;
        _channel = out['channel'] as String;
        _bot = out['email'] as String;
        await _findHosts();
        _mine = false;
        _step = _Step.machines;
      });

  Future<void> _look(Machine m) async {
    setState(() {
      m.looking = true;
      m.trouble = m.plan = null;
    });
    try {
      final out = await widget.core.call('setup.probe', {'host': m.host, 'package': m.package ?? '', 'remote': m.remote});
      m.plan = [for (final p in out['plan'] as List? ?? []) p as String];
    } catch (e) {
      m.trouble = describe(e);
    }
    if (mounted) setState(() => m.looking = false);
  }

  void _toggle(String host, bool on) {
    setState(() => on ? _machines.add(Machine(host)) : _machines.removeWhere((m) => m.host == host));
    if (on) _look(_machines.last);
  }

  Future<void> _choose(Machine m, {bool remote = false}) async {
    final f = remote ? await showDialog<String>(context: context, builder: (_) => RemotePackageDialog(widget.core, m.host)) : await widget.pick();
    if (f == null || !mounted) return;
    setState(() {
      m.package = f;
      m.remote = remote;
    });
    if (m.host.isNotEmpty) await _look(m);
  }

  Future<void> _start() => _try(() async {
        await widget.core.call('setup.start', {
          'own': _mine,
          'rounds': [if (_onPhone) 'phone', if (_onThis) 'app'],
          'machines': [for (final m in _machines) {'host': m.host, 'package': m.package ?? '', 'remote': m.remote, 'proxy': proxyAddress(m.proxy.text)}]
        });
        _said.clear();
        _digits = _myDigits = null;
        _code = null;
        _pairing = null;
        _paired = false;
        widget.approver?.settingUp = true;
        _running = _started = true;
        _step = _Step.run;
        _timer?.cancel();
        _timer = Timer.periodic(widget.every, (_) => _listen());
      });

  Future<void> _listen() async {
    Json out;
    try {
      out = await widget.core.call('setup.events', {'after': _said.length});
    } on SecurlException catch (e) {
      out = {...e.more, 'error': e.message};
    }
    if (!mounted) return;
    setState(() {
      for (final e in out['events'] as List? ?? []) {
        _said.add(e as Json);
        if (e['step'] == 'digits') _digits = e['text'] as String;
        if (e['step'] == 'appcode') {
          _digits = null;
          _pairing = _pairThis(e['text'] as String);
        }
        if (e['step'] == 'paired') {
          _paired = true;
          _keepThis();
        }
      }
      final p = out['picture'] as String?;
      _code = p == null ? null : base64Decode(p);
      _error = out['error'] as String?;
      _running = out['running'] == true;
      if (!_running) _timer?.cancel();
    });
    if (!_running) {
      widget.approver?.settingUp = false;
      if (!_paired) _dropThis();
    }
  }

  /// Answers the code for this computer as a phone would, and shows the digits that it made itself.
  Future<Pairing?> _pairThis(String code) async {
    try {
      final a = widget.approver!;
      final p = await a.pair(code, 'Mac');
      final d = await a.digits(p);
      if (mounted) setState(() => _myDigits = d);
      return p;
    } catch (e) {
      if (mounted) setState(() => _error = 'This computer could not be paired: ${describe(e)}');
      return null;
    }
  }

  /// The person confirmed the digits in the terminal window, so the keys are kept.
  Future<void> _keepThis() async {
    final p = await _pairing;
    if (p == null) return;
    try {
      await widget.approver!.keep(p);
      if (mounted) setState(() => _myDigits = null);
    } catch (e) {
      if (mounted) setState(() => _error = 'This computer could not keep its keys: ${describe(e)}');
    }
  }

  Future<void> _dropThis() async {
    final p = await _pairing;
    _pairing = null;
    if (p != null) await widget.approver!.drop(p);
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Set up securl')),
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 640),
            child: ListView(padding: const EdgeInsets.all(24), children: [
              if (_error != null) Notice(_error!, icon: Icons.error_outline),
              ...switch (_step) { _Step.zulip => _zulip(), _Step.machines => _choice(), _Step.run => _run() },
            ]),
          ),
        ),
      );

  Widget _input(String name, String label, {bool secret = false, String? hint}) => Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: TextField(
          key: Key('setup-$name'),
          controller: _field(name),
          obscureText: secret,
          autocorrect: false,
          enableSuggestions: false,
          decoration: InputDecoration(labelText: label, hintText: hint),
        ),
      );

  Widget _h(String s) => Padding(padding: const EdgeInsets.only(bottom: 12), child: Text(s, style: Theme.of(context).textTheme.titleLarge));

  List<Widget> _zulip() => [
        _h('1. A private channel in Zulip'),
        if (_mySite.isNotEmpty) ...[
          OutlinedButton(onPressed: _busy ? null : () => _try(_useMine), child: const Text('Keep the Zulip bot of this computer')),
          const SizedBox(height: 16),
        ],
        const Text('securl asks you for approvals through Zulip, a chat service. Everything it sends there is encrypted for your phone.'),
        const SizedBox(height: 16),
        OutlinedButton(
          onPressed: () => launchUrl(Uri.parse('https://zulip.com/new/'), mode: LaunchMode.externalApplication),
          child: const Text('I have no organization yet: make one in the browser'),
        ),
        const SizedBox(height: 16),
        _input('site', 'Address of your organization', hint: 'https://yourorg.zulipchat.com'),
        if (!_ownBot) ...[
          _input('email', 'Your email there'),
          _input('password', 'Your Zulip password', secret: true),
          const Text('Used once, to make a bot and a private channel, and then forgotten. If you sign in with Google or GitHub, set a password in Zulip first.'),
        ] else ...[
          const Text('Give a generic bot, and a private channel with you and that bot in it.'),
          _input('bot', 'Email of the bot'),
          _input('key', 'API key of the bot', secret: true),
          _input('channel', 'Name of the channel'),
          _input('user', 'Your own user ID (a number, shown in your Zulip profile)'),
        ],
        _input('proxy', 'Proxy (optional)', hint: 'http://127.0.0.1:1080 or socks5://127.0.0.1:1080'),
        const Text('Only if this computer cannot reach Zulip directly. Your servers and your phone have a setting of their own.'),
        const SizedBox(height: 16),
        FilledButton(key: const Key('setup-connect'), onPressed: _busy ? null : _connect, child: Text(_busy ? 'Connecting...' : 'Connect')),
        TextButton(onPressed: () => setState(() => _ownBot = !_ownBot), child: Text(_ownBot ? 'Make the bot for me' : 'I already have a bot')),
      ];

  List<Widget> _choice() => [
        _h(_mine ? 'Add machines' : '2. Your machines'),
        if (_mine) ...[
          Text('This computer is set up with the bot $_myBot at $_mySite. The machines that you tick get the same, so you need no account here.'),
          const SizedBox(height: 8),
          const Text('Your phone scans one more code, which is for this computer and the new machines together.'),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(key: const Key('setup-other-bot'), onPressed: () => setState(() => _step = _Step.zulip), child: const Text('Use another Zulip bot instead')),
          ),
        ] else
          Text('The bot $_bot works in the private channel "$_channel".'),
        const SizedBox(height: 16),
        _tile(_machines.first),
        for (final h in _hosts) _tile(_machines.where((m) => m.host == h).firstOrNull ?? Machine(h)),
        if (_hosts.isEmpty) const Text('No other machines were found in ~/.ssh/config.'),
        const SizedBox(height: 16),
        if (widget.approver != null) ...[
          const Text('Where do you want to approve requests?'),
          CheckboxListTile(key: const Key('on-phone'), title: const Text('On a phone'), value: _onPhone, onChanged: (v) => setState(() => _onPhone = v!)),
          CheckboxListTile(key: const Key('on-this'), title: const Text('On this Mac'), value: _onThis, onChanged: (v) => setState(() => _onThis = v!)),
          const SizedBox(height: 16),
        ],
        const Notice('A terminal window opens for each machine. You type the passphrase of its vault there. This app never asks for it.', icon: Icons.terminal),
        const SizedBox(height: 8),
        FilledButton(
          key: const Key('setup-start'),
          onPressed: _busy || !(_onPhone || _onThis) || _machines.any((m) => !m.ready) ? null : _start,
          child: Text(_mine
              ? (_machines.length == 1 ? 'Pair ${[if (_onPhone) 'a phone', if (_onThis) 'this Mac'].join(' and ')}' : 'Add ${_machines.length - 1 == 1 ? _machines.last.name : '${_machines.length - 1} machines'}')
              : 'Set up ${_machines.length == 1 ? 'this computer' : '${_machines.length} machines'}'),
        ),
      ];

  Widget _tile(Machine m) {
    final on = _machines.contains(m);
    final plan = m.host.isEmpty && _mine && m.package == null
        ? ['nothing is installed or changed; you type the passphrase of its vault once']
        : m.host.isEmpty
        ? ['install securl for everybody on this Mac, which asks for your password in the terminal window', 'start its daemon']
        : m.plan;
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          CheckboxListTile(
            key: Key('machine-${m.host}'),
            title: Text(m.name),
            value: on,
            onChanged: m.host.isEmpty ? null : (v) => _toggle(m.host, v!),
            secondary: Icon(m.host.isEmpty ? Icons.laptop_mac : Icons.dns),
          ),
          if (on)
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 8),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                if (m.looking) const LinearProgressIndicator(),
                if (m.trouble != null) Text(m.trouble!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
                for (final p in plan ?? const <String>[]) Text('•  $p'),
                if (!(_mine && m.host.isEmpty)) TextField(
                  key: Key('machine-proxy-${m.host}'),
                  controller: m.proxy,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: InputDecoration(labelText: 'Proxy for Zulip on ${m.host.isEmpty ? 'this computer' : m.host} (optional)', hintText: 'empty: keep what it has'),
                ),
                if (m.package != null) Text('Package: ${m.package!.split('/').last}, on ${m.remote ? m.host : 'this computer'}'),
                Wrap(children: [
                  TextButton(onPressed: m.looking ? null : () => _choose(m), child: Text(m.host.isEmpty ? 'Use another package...' : 'Package on this computer...')),
                  if (m.host.isNotEmpty)
                    TextButton(key: Key('remote-package-${m.host}'), onPressed: m.looking ? null : () => _choose(m, remote: true), child: Text('Package on ${m.host}...')),
                  if (m.host.isNotEmpty) TextButton(onPressed: m.looking ? null : () => _look(m), child: const Text('Look again')),
                ]),
              ]),
            ),
        ]),
      ),
    );
  }

  static const _words = {
    'installing': (Icons.download, 'getting ready'),
    'window': (Icons.terminal, 'its terminal window is open: go on there'),
    'ready': (Icons.lock_open, 'its vault is open'),
    'done': (Icons.check_circle, 'is ready'),
  };

  List<Widget> _run() {
    final text = Theme.of(context).textTheme;
    final d = _digits;
    return [
      _h(_finished ? 'securl is ready' : '3. Terminal windows and your phone'),
      for (final e in _said)
        if (_words[e['step']] case (final icon, final words))
          ListTile(dense: true, leading: Icon(icon), title: Text('${(e['host'] as String?) ?? 'This computer'}: $words')),
      if (_code != null) ...[
        const SizedBox(height: 16),
        const Text('On your phone, open Securl, choose "Pair a computer" and scan this. Let nobody photograph it.'),
        const SizedBox(height: 16),
        Center(child: Container(color: Colors.white, padding: const EdgeInsets.all(12), child: Image.memory(_code!, key: const Key('setup-code'), width: 320, filterQuality: FilterQuality.none))),
      ],
      if (d != null && _running) ...[
        const SizedBox(height: 16),
        Text('${d.substring(0, 3)} ${d.substring(3)}', key: const Key('setup-digits'), style: text.displayMedium, textAlign: TextAlign.center),
        const Text('Your phone and the terminal window of this computer must show these digits. Confirm them there, then approve the test requests on your phone.', textAlign: TextAlign.center),
      ],
      if (_myDigits != null && _running) ...[
        const SizedBox(height: 16),
        Text('${_myDigits!.substring(0, 3)} ${_myDigits!.substring(3)}', key: const Key('my-digits'), style: text.displayMedium, textAlign: TextAlign.center),
        const Text('This Mac is being paired. The terminal window of this computer must show these digits: confirm them there.', textAlign: TextAlign.center),
      ],
      const SizedBox(height: 24),
      // The test requests are answered here: going back to the list would stop the setup.
      if (widget.approver case final a? when _running)
        ListenableBuilder(
          listenable: a,
          builder: (context, _) => Column(children: [
            for (final r in a.waiting)
              Card(
                child: ListTile(
                  key: Key('setup-request-${r.id}'),
                  leading: const Icon(Icons.key),
                  title: Text(r.title),
                  subtitle: Text(r.computer.host),
                  trailing: const Icon(Icons.chevron_right),
                  onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => RequestPage(a, r))),
                ),
              ),
          ]),
        ),
      if (_running) OutlinedButton(onPressed: () => widget.core.call('setup.stop'), child: const Text('Stop')),
      if (!_running && !_finished)
        FilledButton(key: const Key('setup-again'), onPressed: () => setState(() => _step = _Step.machines), child: const Text('Back to the machines')),
      if (_finished) ...[
        Text('Agents and the command line can now use securl on these machines. Requests come to ${[if (_onPhone) 'your phone', if (_onThis) 'this Mac, while this app is open'].join(' and to ')}.'),
        const SizedBox(height: 16),
        FilledButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Done')),
      ],
    ];
  }
}
