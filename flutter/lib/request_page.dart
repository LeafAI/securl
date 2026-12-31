import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import 'main.dart';
import 'model.dart';

class RequestPage extends StatefulWidget {
  const RequestPage(this.m, this.r, {super.key});
  final Approver m;
  final Request r;
  @override
  State<RequestPage> createState() => _RequestPageState();
}

class _RequestPageState extends State<RequestPage> {
  final _text = <String, TextEditingController>{};
  final _on = <String, bool>{};
  final _reason = TextEditingController();
  late Choice? _choice = widget.r.choices.firstOrNull;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    for (final c in _text.values) {
      c.clear();
      c.dispose();
    }
    _reason.dispose();
    super.dispose();
  }

  List<Field> get _all => [...widget.r.fields, ...?_choice?.fields];
  bool _shown(Field f) {
    final all = _all;
    final need = f.requires;
    if (need != null && !(_on[need] == true && all.any((x) => x.name == need && _shown(x)))) return false;
    return f.unless == null || _on[f.unless] != true;
  }

  Future<void> _send(bool yes) async {
    final fields = <String, String>{};
    if (yes) {
      for (final f in _all.where(_shown)) {
        final v = f.check ? (_on[f.name] == true ? 'yes' : 'no') : _text[f.name]?.text ?? '';
        if (v.isEmpty && !f.optional) return setState(() => _error = 'Please fill in: ${f.label}');
        if (v.isNotEmpty) fields[f.name] = v;
      }
      final w = _choice?.warning;
      if (w != null && !await confirm(context, _choice!.label, w, 'Go on')) return;
    }
    if (!mounted) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.m.answer(widget.r, {
        'action': yes ? 'submit' : 'reject',
        if (yes) 'fields': fields,
        if (yes && _choice != null) 'choice': _choice!.value,
        if (!yes) 'reason': _reason.text.trim(),
      });
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(yes ? 'Approved' : 'Rejected')));
      Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
      _busy = false;
      _error = describe(e);
    });
      }
    }
  }

  Widget _field(Field f) {
    if (f.check) {
      return CheckboxListTile(
          key: Key('field-${f.name}'), contentPadding: EdgeInsets.zero, title: Text(f.label), value: _on[f.name] ?? false, onChanged: (v) => setState(() => _on[f.name] = v ?? false));
    }
    final img = f.image;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      if (img != null && img.startsWith('data:image/') && img.contains(';base64,')) Padding(padding: const EdgeInsets.only(top: 12), child: Image.memory(base64Decode(img.split(';base64,').last))),
      TextField(
        key: Key('field-${f.name}'),
        controller: _text.putIfAbsent(f.name, TextEditingController.new),
        obscureText: f.secret,
        autocorrect: false,
        enableSuggestions: false,
        decoration: InputDecoration(labelText: f.label),
      ),
    ]);
  }

  Widget _row(String label, String? value) => value == null
      ? const SizedBox.shrink()
      : Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text(label, style: Theme.of(context).textTheme.labelMedium), SelectableText(value)]),
        );

  @override
  Widget build(BuildContext context) {
    final r = widget.r;
    final open = r.open;
    final site = r.text('site');
    return ListenableBuilder(
      listenable: widget.m,
      builder: (context, _) {
        final live = widget.m.isOpen(r);
        final can = live && !_busy;
        return Scaffold(
          appBar: AppBar(title: Text(r.title)),
          body: ListView(padding: const EdgeInsets.all(24), children: [
            if (!live && !_busy) const Notice('This request is over: it expired, or it was answered elsewhere.', icon: Icons.schedule),
            if (r.text('note') != null) Notice(r.text('note')!),
            if (site != null && site.startsWith('http://')) const Notice('This site is not encrypted: others on the way can read what you type.', icon: Icons.lock_open),
            _row('Site', site),
            _row('Computer', r.computer.host),
            _row('What securl will do', r.text('detail')),
            _row('Reason given by the agent (not checked)', r.text('reason')),
            _row('Valid until', clock(r.expires)),
            if (open != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: OutlinedButton(onPressed: can ? () => launchUrl(open, mode: LaunchMode.externalApplication) : null, child: Text('Open ${open.host} in the browser')),
              ),
            if (r.choices.isNotEmpty)
              RadioGroup<String>(
                groupValue: _choice?.value,
                onChanged: (v) => setState(() => _choice = r.choices.firstWhere((c) => c.value == v)),
                child: Column(children: [
                  for (final c in r.choices) RadioListTile<String>(key: Key('choice-${c.value}'), contentPadding: EdgeInsets.zero, value: c.value, title: Text(c.label)),
                ]),
              ),
            AutofillGroup(child: Column(children: [for (final f in _all.where(_shown)) _field(f)])),
            const SizedBox(height: 24),
            if (r.text('warning') != null) Text(r.text('warning')!),
            if (_error != null) Notice(_error!, icon: Icons.error_outline),
            const SizedBox(height: 16),
            TextField(controller: _reason, maxLength: 200, decoration: const InputDecoration(labelText: 'Why you reject it (optional)')),
          ]),
          // Always in sight, however long the form is.
          bottomNavigationBar: SafeArea(
            child: Padding(
              padding: EdgeInsets.fromLTRB(24, 8, 24, 12 + MediaQuery.viewInsetsOf(context).bottom),
              child: Row(children: [
                Expanded(child: OutlinedButton(key: const Key('reject'), onPressed: can ? () => _send(false) : null, child: const Text('Reject'))),
                const SizedBox(width: 16),
                Expanded(child: FilledButton.icon(key: const Key('approve'), icon: const Icon(Icons.fingerprint), onPressed: can ? () => _send(true) : null, label: const Text('Approve'))),
              ]),
            ),
          ),
        );
      },
    );
  }
}
