import 'package:flutter/material.dart';

import 'model.dart';
import 'pair_page.dart';
import 'request_page.dart';
import 'setup_page.dart';

void main() => runApp(ApproverApp(Approver()));

/// How long the app may be in the background before it forgets its keys and asks again.
const keepOpen = Duration(minutes: 2);

class ApproverApp extends StatefulWidget {
  const ApproverApp(this.model, {super.key});
  final Approver model;
  @override
  State<ApproverApp> createState() => _ApproverAppState();
}

class _ApproverAppState extends State<ApproverApp> with WidgetsBindingObserver {
  final _nav = GlobalKey<NavigatorState>();
  DateTime? _away;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.model.unlock();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    final m = widget.model;
    if (s == AppLifecycleState.paused || s == AppLifecycleState.hidden) {
      _away ??= DateTime.now();
      m.pause();
    } else if (s == AppLifecycleState.resumed && _away != null) {
      final long = DateTime.now().difference(_away!) > keepOpen;
      _away = null;
      if (long && m.unlocked && !m.settingUp) {
        _nav.currentState?.popUntil((r) => r.isFirst);
        m.lock();
        m.unlock();
      } else {
        m.resume();
      }
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  ThemeData _theme(Brightness b) => ThemeData(colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff1a5fd0), brightness: b));

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Securl',
        navigatorKey: _nav,
        debugShowCheckedModeBanner: false,
        theme: _theme(Brightness.light),
        darkTheme: _theme(Brightness.dark),
        home: ListenableBuilder(listenable: widget.model, builder: (_, _) => HomePage(widget.model)),
      );
}

String clock(DateTime t) => '${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}';

class HomePage extends StatelessWidget {
  const HomePage(this.m, {super.key});
  final Approver m;

  void _setUp(BuildContext c) => Navigator.of(c).push(MaterialPageRoute<void>(builder: (_) => SetupPage(m.core, proxy: m.proxy, keepProxy: m.useProxy, approver: m)));

  void _pair(BuildContext c) => Navigator.of(c).push(MaterialPageRoute<void>(builder: (_) => PairPage(m)));

  @override
  Widget build(BuildContext context) {
    if (!m.unlocked) return _Locked(m);
    final text = Theme.of(context).textTheme;
    final waiting = m.waiting, missed = m.missed;
    return Scaffold(
      appBar: AppBar(title: const Text('Securl'), actions: [
        if (canSetUp) TextButton.icon(key: const Key('set-up'), icon: const Icon(Icons.settings_suggest), onPressed: () => _setUp(context), label: const Text('Machines')),
        IconButton(key: const Key('proxy'), tooltip: 'Proxy', icon: Icon(m.proxy.isEmpty ? Icons.public : Icons.vpn_lock), onPressed: () => showDialog<void>(context: context, builder: (_) => ProxyDialog(m))),
        IconButton(key: const Key('pair'), tooltip: 'Pair a computer', icon: const Icon(Icons.add_link), onPressed: () => _pair(context)),
      ]),
      body: RefreshIndicator(
        onRefresh: m.refresh,
        child: ListView(padding: const EdgeInsets.all(16), children: [
          if (m.software)
            const Notice('This device has no hardware that protects the keys. Use it for tests only.', icon: Icons.warning_amber),
          for (final c in m.computers)
            if (c.trouble != null) Notice('${c.host}: ${c.trouble}', icon: Icons.cloud_off),
          if (m.computers.isEmpty) ...[
            const SizedBox(height: 48),
            Center(child: Image.asset('assets/logo.png', width: 96)),
            const SizedBox(height: 24),
            Text('No computer is paired yet', style: text.titleLarge, textAlign: TextAlign.center),
            const SizedBox(height: 8),
            Text(canSetUp ? 'This Mac gets no requests until it is paired. Set up securl, and choose to approve on this Mac.' : 'Run "securl device add" on the computer, then scan the code it shows.',
                textAlign: TextAlign.center),
            const SizedBox(height: 24),
            if (canSetUp) ...[
              Center(child: FilledButton(key: const Key('set-up-first'), onPressed: () => _setUp(context), child: const Text('Set up securl on this Mac and your servers'))),
              const SizedBox(height: 12),
            ],
            Center(child: FilledButton(key: const Key('pair-first'), onPressed: () => _pair(context), child: const Text('Pair a computer'))),
          ] else if (waiting.isEmpty)
            const Padding(padding: EdgeInsets.symmetric(vertical: 48), child: Center(child: Text('Nothing is waiting for you.'))),
          for (final r in waiting)
            Card(
              child: ListTile(
                key: Key('request-${r.id}'),
                leading: const Icon(Icons.key),
                title: Text(r.title),
                subtitle: Text([r.text('site'), r.computer.host, 'until ${clock(r.expires)}'].nonNulls.join('  ·  ')),
                trailing: const Icon(Icons.chevron_right),
                onTap: () => Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => RequestPage(m, r))),
              ),
            ),
          if (missed.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 24), child: Text('Missed', style: text.titleMedium)),
          for (final r in missed)
            ListTile(
              enabled: false,
              leading: const Icon(Icons.schedule),
              title: Text(r.title),
              subtitle: Text([r.text('site'), r.computer.host, 'expired ${clock(r.expires)}'].nonNulls.join('  ·  ')),
            ),
          if (m.computers.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 24), child: Text('Computers', style: text.titleMedium)),
          for (final c in m.computers)
            ListTile(
              leading: const Icon(Icons.computer),
              title: Text(c.host),
              trailing: IconButton(tooltip: 'Forget', icon: const Icon(Icons.delete_outline), onPressed: () => _forget(context, c)),
            ),
        ]),
      ),
    );
  }

  Future<void> _forget(BuildContext context, Computer c) async {
    final yes = await confirm(context, 'Forget ${c.host}?', 'This device can then not answer its requests. Also run "securl device remove" on the computer.', 'Forget');
    if (yes) await m.forget(c);
  }
}

/// Asks for the proxy of this device.
class ProxyDialog extends StatefulWidget {
  const ProxyDialog(this.m, {super.key});
  final Approver m;
  @override
  State<ProxyDialog> createState() => _ProxyDialogState();
}

class _ProxyDialogState extends State<ProxyDialog> {
  late final _address = TextEditingController(text: widget.m.proxy);
  String? _error;

  @override
  void dispose() {
    _address.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    try {
      await widget.m.useProxy(_address.text);
      if (mounted) Navigator.pop(context);
    } catch (e) {
      if (mounted) setState(() => _error = describe(e));
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('Proxy'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Only if this device cannot reach Zulip directly. 127.0.0.1 means this device itself.'),
          TextField(
            key: const Key('proxy-address'),
            controller: _address,
            autocorrect: false,
            enableSuggestions: false,
            keyboardType: TextInputType.url,
            decoration: InputDecoration(labelText: 'Address (empty: no proxy)', hintText: 'http://host:port or socks5://host:port', errorText: _error, errorMaxLines: 3),
          ),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
          FilledButton(key: const Key('proxy-save'), onPressed: _save, child: const Text('Save')),
        ],
      );
}

Future<bool> confirm(BuildContext context, String title, String text, String yes) async =>
    await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(title: Text(title), content: Text(text), actions: [
        TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
        FilledButton(key: const Key('confirm'), onPressed: () => Navigator.pop(c, true), child: Text(yes)),
      ]),
    ) ??
    false;

class Notice extends StatelessWidget {
  const Notice(this.text, {this.icon = Icons.info_outline, super.key});
  final String text;
  final IconData icon;
  @override
  Widget build(BuildContext context) => Card(
        color: Theme.of(context).colorScheme.secondaryContainer,
        child: ListTile(leading: Icon(icon), title: Text(text, style: Theme.of(context).textTheme.bodyMedium)),
      );
}

class _Locked extends StatelessWidget {
  const _Locked(this.m);
  final Approver m;
  @override
  Widget build(BuildContext context) => Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(32),
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              Image.asset('assets/logo.png', width: 112),
              const SizedBox(height: 32),
              if (m.error != null) ...[Text(m.error!, textAlign: TextAlign.center), const SizedBox(height: 16)],
              if (m.loading) const CircularProgressIndicator() else FilledButton(key: const Key('unlock'), onPressed: m.unlock, child: const Text('Unlock')),
            ]),
          ),
        ),
      );
}
