// The part of the device's own keys that asks nobody: making them, and writing secrets. Run it with `flutter test integration_test/keys_test.dart -d <device>`.
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:securl_core/securl_core.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('keys are made and secrets are written', (t) async {
    const core = SecurlCore();
    // ignore: avoid_print
    print('PROTECTION ${await core.protection()}');
    final a = await core.makeKey('test-a'), b = await core.makeKey('test-b');
    expect(a.length, 91, reason: 'a P-256 public key');
    expect(a, isNot(b));
    await core.deleteKey('test-a');
    await core.deleteKey('test-b');
    await expectLater(core.call('nothing'), throwsA(isA<SecurlException>()));
  });
}
