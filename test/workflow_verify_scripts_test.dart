import 'dart:io';

import 'package:test/test.dart';

void main() {
  test('compile workflows reference existing verify shell scripts', () {
    final build = File('.github/workflows/build.yml').readAsStringSync();
    for (final script in [
      'scripts/verify-frozen-source.sh',
      'scripts/verify-compile-assembly.sh',
    ]) {
      expect(
        build.contains(script),
        isTrue,
        reason: 'build workflow must invoke $script',
      );
      expect(
        File(script).existsSync(),
        isTrue,
        reason: 'trusted workflow script $script must exist',
      );
    }
    expect(
      build.contains('run: scripts/verify-frozen-source\n'),
      isFalse,
    );
    expect(
      build.contains('run: scripts/verify-compile-assembly\n'),
      isFalse,
    );
  });
}
