import 'dart:io';

import 'package:flutter/material.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'main.dart';
import 'model.dart';

class PairPage extends StatefulWidget {
  const PairPage(this.m, {super.key});
  final Approver m;
  @override
  State<PairPage> createState() => _PairPageState();
}

class _PairPageState extends State<PairPage> {
  final _code = TextEditingController();
  bool _scan = false, _busy = false;
  String? _error, _digits;
  Pairing? _pairing;
  bool _kept = false;

  @override
  void dispose() {
    final p = _pairing;
    if (p != null && !_kept) widget.m.drop(p);
    _code.dispose();
    super.dispose();
  }

  String get _name => switch (Platform.operatingSystem) { 'ios' => 'iPhone', 'android' => 'Android phone', 'macos' => 'Mac', final s => s };

  Future<void> _start(String code) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _scan = false;
      _error = null;
    });
    _code.clear();
    try {
      final p = _pairing = await widget.m.pair(code, _name);
      if (!mounted) return;
      final d = await widget.m.digits(p);
      if (mounted) setState(() => _digits = d);
    } catch (e) {
      if (mounted) setState(() => _error = describe(e));
    }
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _done() async {
    setState(() => _busy = true);
    try {
      await widget.m.keep(_pairing!);
      _kept = true;
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
      _error = describe(e);
      _busy = false;
    });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final text = Theme.of(context).textTheme;
    final d = _digits;
    return Scaffold(
      appBar: AppBar(title: const Text('Pair a computer')),
      body: ListView(padding: const EdgeInsets.all(24), children: [
        if (_error != null) Notice(_error!, icon: Icons.error_outline),
        if (d != null) ...[
          const Text('The terminal must show exactly these digits:'),
          const SizedBox(height: 24),
          Text('${d.substring(0, 3)} ${d.substring(3)}', key: const Key('digits'), style: text.displayMedium, textAlign: TextAlign.center),
          const SizedBox(height: 24),
          Text('This pairs: ${[for (final c in _pairing!.computers) c.host].join(', ')}'),
          const SizedBox(height: 16),
          const Text('If they are the same, answer "y" in the terminal, then continue here. If they differ, somebody else used the code: cancel on both.'),
          const SizedBox(height: 24),
          FilledButton(key: const Key('same'), onPressed: _busy ? null : _done, child: const Text('They are the same')),
          TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Cancel')),
        ] else if (_busy) ...[
          const SizedBox(height: 48),
          const Center(child: CircularProgressIndicator()),
          const SizedBox(height: 24),
          const Text('Waiting for the computer...', textAlign: TextAlign.center),
        ] else ...[
          const Text('Run this on the computer, and keep its screen to yourself:'),
          const SizedBox(height: 8),
          SelectableText('securl device add', style: text.titleMedium?.copyWith(fontFamily: 'monospace')),
          const SizedBox(height: 24),
          if (_scan)
            SizedBox(
              height: 320,
              child: ClipRRect(
                borderRadius: BorderRadius.circular(16),
                child: MobileScanner(
                  onDetect: (c) {
                    final v = c.barcodes.map((b) => b.rawValue ?? '').where((v) => v.startsWith('securl-pair:')).firstOrNull;
                    if (v != null) _start(v);
                  },
                ),
              ),
            )
          else
            FilledButton.icon(icon: const Icon(Icons.qr_code_scanner), onPressed: () => setState(() => _scan = true), label: const Text('Scan the code')),
          const SizedBox(height: 32),
          const Text('Without a camera: run it with --text and paste what it prints.'),
          TextField(key: const Key('code'), controller: _code, autocorrect: false, enableSuggestions: false, maxLines: 3, minLines: 1, decoration: const InputDecoration(labelText: 'Pairing code')),
          const SizedBox(height: 8),
          OutlinedButton(key: const Key('use-code'), onPressed: () => _start(_code.text), child: const Text('Use this code')),
        ],
      ]),
    );
  }
}
