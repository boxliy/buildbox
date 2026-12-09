import 'dart:io';

import 'package:test/test.dart';
import 'package:yaml/yaml.dart';
import 'package:buildbox_tools/src/core.dart';

void main() {
  test(
    'delivered caller reusable and Dart-tool pins match exact committed bytes',
    () async {
      final caller =
          File('.github/workflows/build.yml').readAsStringSync() +
          File('.github/workflows/validate-material.yml').readAsStringSync();
      for (final match in RegExp(
        r'uses: boxliy/buildbox/\.github/workflows/(prepare|sign|finalize|validate-signing-material)\.yml@([0-9a-f]{40})',
      ).allMatches(caller)) {
        final path = '.github/workflows/${match[1]}.yml';
        final committed = await tool(['git', 'show', '${match[2]}:$path']);
        expect(
          committed,
          File(path).readAsStringSync(),
          reason: 'reusable workflow pin $path',
        );
      }
      final pins = <String>{};
      final validator =
          loadYaml(
                File(
                  '.github/workflows/validate-material.yml',
                ).readAsStringSync(),
              )
              as YamlMap;
      final validationJob = validator['jobs']['validate'];
      final validatorSha = validationJob['with']['validator_sha'] as String;
      expect(validationJob['uses'], endsWith('@$validatorSha'));
      for (final file in Directory(
        '.github/workflows',
      ).listSync().whereType<File>()) {
        pins.addAll(
          RegExp(
            r'ref: ([0-9a-f]{40})',
          ).allMatches(file.readAsStringSync()).map((match) => match[1]!),
        );
      }
      expect(
        pins.length,
        1,
        reason:
            'all trusted stage checkouts must use one exact delivered tools revision',
      );
      final paths = [
        'pubspec.yaml',
        'pubspec.lock',
        ...Directory(
          'scripts',
        ).listSync(recursive: true).whereType<File>().map((file) => file.path),
        ...Directory(
          'lib',
        ).listSync(recursive: true).whereType<File>().map((file) => file.path),
        ...Directory(
          'bin',
        ).listSync(recursive: true).whereType<File>().map((file) => file.path),
      ];
      for (final pin in pins) {
        for (final path in paths) {
          expect(
            await tool(['git', 'show', '$pin:$path']),
            File(path).readAsStringSync(),
            reason: 'trusted code pin $path',
          );
        }
      }
      for (final path in paths) {
        expect(
          await tool(['git', 'show', '$validatorSha:$path']),
          File(path).readAsStringSync(),
          reason: 'material validator code pin $path',
        );
      }
    },
  );

}
