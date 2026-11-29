import 'dart:convert';
import 'dart:io';
import 'package:test/test.dart';
import 'package:buildbox_tools/src/core.dart';
import 'package:buildbox_tools/src/spec.dart';
import 'fixtures.dart';

Json _shellSpec({bool withHome = true}) {
  final spec = nativeSpec();
  spec['appConfiguration'] = appConfigurationWithShell(
    spec,
    withHome: withHome,
  );
  return spec;
}

Json _shell(Json spec) => spec['appConfiguration']['shell'] as Json;
Json _home(Json spec) => _shell(spec)['home'] as Json;
Json _firstHomeItem(Json spec) => _home(spec)['items'][0] as Json;

void main() {
  test(
    'revision manifest preserves emitted zero appearance revision and rejects malformed shape',
    () {
      final spec = nativeSpec();
      spec['revisionManifest'] = <String, dynamic>{
        'featureRevision': 1,
        'shellRevision': 1,
        'appearanceRevision': 0,
        'resourceRevision': 1,
      };
      validateSpec(spec);
      final originalHash = specDigest(spec);
      spec['revisionManifest']['appearanceRevision'] = 1;
      expect(specDigest(spec), isNot(originalHash));
      for (final mutation in <void Function(Json)>[
        (m) => m['featureRevision'] = 0,
        (m) => m['shellRevision'] = -1,
        (m) => m['appearanceRevision'] = -1,
        (m) => m['resourceRevision'] = 1.0,
        (m) => m['unknown'] = 1,
        (m) => m.remove('featureRevision'),
      ]) {
        final changed = clone(spec);
        mutation(changed['revisionManifest'] as Json);
        expect(() => validateSpec(changed), throwsA(anything));
      }
    },
  );
  test('canonical bytes and SHA match Hawk fixed vectors', () {
    final vectors =
        jsonDecode(
              File(
                'test/fixtures/dart_canonical_vectors.json',
              ).readAsStringSync(),
            )
            as List;
    for (final vector in vectors) {
      final value = strictJson(vector['json'] as String);
      expect(
        canonical(value),
        vector['canonical'],
        reason: vector['name'] as String,
      );
      expect(hashJson(value), vector['sha256']);
    }
  });
  test('strict JSON rejects duplicate keys, nonfinite, and trailing data', () {
    for (final input in [
      '{"a":1,"a":2}',
      '{"nested":{"a":1,"a":2}}',
      'NaN',
      '1e999',
      '{}[]',
      '{"schemaVersion":2.0,"schemaVersion":2}',
    ]) {
      expect(() => strictJson(input), throwsA(anything), reason: input);
    }
  });
  test(
    'native identity matches Hawk fixed digest and excludes attempt prefix',
    () {
      final fixture = readJson('tests/fixtures/build_spec_v2_identity.json');
      const pinned =
          'sha256:f8470aa9f9f3ac4476ffa3ea41fd781c696149b74dd85741ec35df3e850838f1';
      final config = fixture['input'] as Json;
      expect(fixture['sha256'], pinned);
      expect(
        canonical({...config}..remove('artifactPrefix')),
        fixture['canonicalJson'],
      );
      expect(specDigest(config), pinned);
      final changed = clone(config)..['artifactPrefix'] = 'new/attempt/';
      expect(specDigest(changed), pinned);
      changed['assembly']['revision']++;
      expect(specDigest(changed), isNot(pinned));
    },
  );
  test('historical native payload validates with a legacy shell', () {
    final fixture = readJson('tests/fixtures/build_spec_v2_identity.json');
    // The digest vector contains placeholder brand bytes and SHA.
    final legacy = clone(fixture['input'] as Json)..remove('brandResources');
    legacy['appConfiguration'] = appConfigurationWithShell(legacy);
    expect(validateSpec(legacy), legacy);
  });
  test('legacy and unified shell shapes both validate', () {
    final legacy = _shellSpec(withHome: false);
    final unified = _shellSpec();
    final original = clone(unified);
    expect(validateSpec(legacy), legacy);
    expect(validateSpec(unified), original);
    expect(specDigest(unified), isNot(specDigest(legacy)));
    _home(unified)['configured'] = false;
    _firstHomeItem(unified)['label'] = '';
    validateSpec(unified);
    _home(unified)['items'] = [];
    validateSpec(unified);
    _home(unified)['configured'] = true;
    validateSpec(unified);
  });
  test('every Home field influences the digest within the same spec', () {
    final spec = _shellSpec();
    final digest = specDigest(validateSpec(spec));
    for (final mutation in <void Function(Json)>[
      (s) => _home(s)['configured'] = false,
      (s) => _home(s)['revision'] = 1,
      (s) => _home(s)['items'].removeLast(),
      (s) => _firstHomeItem(s)['id'] = '2',
      (s) => _firstHomeItem(s)['entryKey'] = 'SCAN_DOCUMENT',
      (s) => _firstHomeItem(s)['featureKey'] = 'SETTINGS',
      (s) => _firstHomeItem(s)['modeTag'] = 'photo',
      (s) => _firstHomeItem(s)['tier'] = 'secondary',
      (s) => _firstHomeItem(s)['sortOrder'] = 0,
      (s) => _firstHomeItem(s)['label'] = '',
    ]) {
      final changed = clone(spec);
      mutation(changed);
      expect(specDigest(validateSpec(changed)), isNot(digest));
    }
    final reordered = clone(spec)..['artifactPrefix'] = 'new/attempt/';
    _shell(reordered)['home'] = Json.fromEntries(
      _home(reordered).entries.toList().reversed,
    );
    expect(specDigest(validateSpec(reordered)), digest);
  });
  test('shell rejects missing or extra keys in either shape', () {
    final legacy = _shellSpec(withHome: false);
    _shell(legacy)
      ..remove('startupFeature')
      ..['other'] = 'HOME';
    final unified = _shellSpec();
    _shell(unified)['other'] = true;
    final missing = _shellSpec();
    _shell(missing).remove('appBar');
    for (final invalid in [legacy, unified, missing]) {
      expect(() => validateSpec(invalid), throwsFormatException);
    }
  });
  test('Home rejects invalid object shape and values', () {
    for (final mutation in <void Function(Json)>[
      (s) => _shell(s)['home'] = null,
      (s) => _shell(s)['home'] = [],
      (s) => _home(s)['unexpected'] = true,
      (s) => _home(s).remove('configured'),
      (s) => _home(s).remove('revision'),
      (s) => _home(s).remove('items'),
      (s) => _home(s)['configured'] = 'true',
      (s) => _home(s)['revision'] = 1.0,
      (s) => _home(s)['revision'] = -1,
      (s) => _home(s)['revision'] = double.infinity,
      (s) => _home(s)['items'] = {},
      (s) => _home(s)['items'] = [false],
    ]) {
      final invalid = _shellSpec();
      mutation(invalid);
      expect(() => validateSpec(invalid), throwsFormatException);
    }
  });
  test('Home validates each item even when configured is false', () {
    final invalidFields = <String, List<Object?>>{
      'featureKey': [
        '',
        ' SCAN',
        'SCAN\n',
        'scan',
        'É',
        'S-CAN',
        '1SCAN',
        'A' * 65,
        'MISSING',
        false,
      ],
      'tier': ['tertiary', 'Primary', 1],
      'sortOrder': [1.0, '1', double.nan],
      for (final key in ['id', 'entryKey', 'modeTag', 'label'])
        key: [null, 1, 'a' * 257, 'a\x00b', 'a\x85b'],
    };
    for (final configured in [true, false]) {
      final spec = _shellSpec();
      _home(spec)['configured'] = configured;
      for (final field in invalidFields.entries) {
        for (final value in field.value) {
          final invalid = clone(spec);
          _firstHomeItem(invalid)[field.key] = value;
          expect(
            () => validateSpec(invalid),
            throwsFormatException,
            reason: field.key,
          );
        }
      }
      for (final required in ['featureKey', 'tier', 'sortOrder']) {
        final invalid = clone(spec);
        _firstHomeItem(invalid).remove(required);
        expect(
          () => validateSpec(invalid),
          throwsFormatException,
          reason: required,
        );
      }
      _firstHomeItem(spec)['unknown'] = true;
      expect(() => validateSpec(spec), throwsFormatException);
    }
  });
  test(
    'Home rejects each shell-only key even when the feature is resolved',
    () {
      for (final feature in [
        'HOME',
        'AUTH',
        'APP_BAR',
        'BANNER',
        'PRINT_PREVIEW',
      ]) {
        final spec = _shellSpec();
        final app = spec['appConfiguration'] as Json;
        if (feature != 'HOME') {
          app['explicitEnabledFeatures'].add(feature);
          app['resolvedFeatures'].add(feature);
          app['appearance']['presentations'][0]['featureKeys'].add(feature);
        }
        validateSpec(spec);
        _firstHomeItem(spec)['featureKey'] = feature;
        expect(
          () => validateSpec(spec),
          throwsA(
            isA<FormatException>().having(
              (e) => e.message,
              'message',
              contains('reserved for the shell'),
            ),
          ),
          reason: feature,
        );
      }
    },
  );
  test('current native spec validates without any legacy adapter', () {
    validateSpec(nativeSpec());
    final old = nativeSpec()..['schemaVersion'] = 1;
    expect(() => validateSpec(old), throwsFormatException);
  });
  test(
    'scope versions IDs resources unknown fields and target mutations reject',
    () {
      final mutations = <void Function(Json)>[
        (s) => s['unexpected'] = true,
        (s) => s['tenantId'] = 1,
        (s) => s['targets'] = ['apk', 'ipa'],
        (s) => s['targets'] = ['apk', 'aab'],
        (s) => s['frozenInputs']['buildNumber'] = 0,
        (s) => s['frozenInputs']['buildNumber'] = 2100000001,
        (s) => s['frozenInputs']['commitSha'] = 'main',
        (s) => s['frozenInputs']['sourceRepo'] = 'other/repo',
        (s) => s['frozenInputs']['fvmrc']['path'] = '../fvmrc',
        (s) => s['frozenInputs']['brandAssets'][0]['path'] =
            'waterfowl/../private',
        (s) => s['frozenInputs']['unknown'] = true,
      ];
      for (final mutation in mutations) {
        final spec = nativeSpec();
        mutation(spec);
        expect(() => validateSpec(spec), throwsA(anything));
      }
    },
  );
  test(
    'native catalog source selection platform and digest tampering reject',
    () {
      for (final mutation in <void Function(Json)>[
        (s) => s['releaseId'] = '1',
        (s) => s['assembly']['catalogDigest'] = 'sha256:${'0' * 64}',
        (s) => s['assembly']['catalog']['sourceCommit'] = 'b' * 40,
        (s) => s['assembly']['selections'][0]['presentation'] = 'UNKNOWN',
        (s) => s['dartDefines']['SWAN_INTERNAL_BUILD'] = 'true',
      ]) {
        final spec = nativeSpec();
        mutation(spec);
        expect(() => validateSpec(spec), throwsA(anything));
      }
    },
  );

  test('sourceRef releases frozen commit toolchain and resource pins', () {
    final spec = nativeSpec();
    spec['sourceRef'] = 'latest';
    spec['frozenInputs']['sourceRef'] = 'latest';
    spec['commitSha'] = 'latest';
    spec['frozenInputs']['commitSha'] = 'latest';
    (spec['frozenInputs'] as Map).remove('fvmrc');
    spec['frozenInputs']['builtinResources'] = <Object?>[];
    spec['frozenInputs']['languages'] = <Object?>[];
    spec['frozenInputs']['fvmrc'] = {'path': 'waterfowl/.fvmrc', 'sha256': ''};
    validateSpec(spec);
    final withoutRef = nativeSpec();
    withoutRef['frozenInputs']['fvmrc']['sha256'] = '';
    expect(() => validateSpec(withoutRef), throwsA(anything));

    final tagged = nativeSpec();
    tagged['sourceRef'] = 'v1.2.3';
    tagged['frozenInputs']['sourceRef'] = 'v1.2.3';
    tagged['commitSha'] = 'v1.2.3';
    tagged['frozenInputs']['commitSha'] = 'v1.2.3';
    (tagged['frozenInputs'] as Map).remove('fvmrc');
    validateSpec(tagged);

    final branch = nativeSpec();
    branch['sourceRef'] = 'release/v1.2.3';
    branch['frozenInputs']['sourceRef'] = 'release/v1.2.3';
    branch['commitSha'] = 'release/v1.2.3';
    branch['frozenInputs']['commitSha'] = 'release/v1.2.3';
    (branch['frozenInputs'] as Map).remove('fvmrc');
    validateSpec(branch);

    final ios = nativeSpec();
    ios['platform'] = 'ios';
    ios['frozenInputs']['platform'] = 'ios';
    ios['targets'] = ['ipa'];
    ios['sourceRef'] = 'local';
    ios['frozenInputs']['sourceRef'] = 'local';
    ios['frozenInputs']['xcodeBuild'] = '';
    (ios['frozenInputs'] as Map).remove('fvmrc');
    for (final item in ios['assembly']['catalog']['presentations'] as List) {
      (item['platforms'] as List).add('ios');
    }
    ios['assembly']['catalogDigest'] = hashJson(ios['assembly']['catalog']);
    validateSpec(ios);

    for (final ref in [
      '../main',
      '-latest',
      '/main',
      'main/',
      'a@b',
      'a b',
      'a' * 129,
    ]) {
      final bad = nativeSpec();
      bad['sourceRef'] = ref;
      bad['frozenInputs']['sourceRef'] = ref;
      expect(() => validateSpec(bad), throwsA(anything));
    }
  });
}
