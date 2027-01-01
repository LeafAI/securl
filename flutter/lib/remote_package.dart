import 'package:flutter/material.dart';
import 'package:securl_core/securl_core.dart';

import 'model.dart';

/// Asks for a package that is on a machine already: one that was found there, or a path. Gives back its path.
class RemotePackageDialog extends StatefulWidget {
  const RemotePackageDialog(this.core, this.host, {super.key});
  final SecurlCore core;
  final String host;
  @override
  State<RemotePackageDialog> createState() => _RemotePackageDialogState();
}

class _RemotePackageDialogState extends State<RemotePackageDialog> {
  final _path = TextEditingController();
  List<String>? _found;
  String? _trouble;

  @override
  void initState() {
    super.initState();
    _look();
  }

  Future<void> _look() async {
    try {
      final out = await widget.core.call('setup.packages', {'host': widget.host});
      _found = [for (final p in out['packages'] as List? ?? []) p as String];
    } catch (e) {
      _trouble = describe(e);
    }
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _path.dispose();
    super.dispose();
  }

  void _take(String path) {
    if (path.trim().isNotEmpty) Navigator.pop(context, path.trim());
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: Text('A package on ${widget.host}'),
        content: SizedBox(
          width: 560,
          child: SingleChildScrollView(
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              if (_trouble != null) Text(_trouble!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
              if (_found == null && _trouble == null) const LinearProgressIndicator(),
              if (_found?.isEmpty ?? false) const Text('No package of securl was found in your home directory or in /tmp there.'),
              for (final p in _found ?? const <String>[])
                ListTile(dense: true, contentPadding: EdgeInsets.zero, leading: const Icon(Icons.inventory_2_outlined), title: Text(p), onTap: () => _take(p)),
              TextField(
                key: const Key('remote-path'),
                controller: _path,
                autocorrect: false,
                enableSuggestions: false,
                onSubmitted: _take,
                decoration: const InputDecoration(labelText: 'Or its path on that machine', hintText: '~/builds/securl.rpm'),
              ),
            ]),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
          FilledButton(key: const Key('remote-use'), onPressed: () => _take(_path.text), child: const Text('Use this path')),
        ],
      );
}
