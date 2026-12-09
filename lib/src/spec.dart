import 'dart:convert';
import 'core.dart';

part 'spec_app_configuration.dart';

const _featureKeyPattern = r'[A-Z][A-Z0-9_]{0,63}';
void keys(Json value, Set<String> allowed, {bool exact = false}) => require(
  value.keys.every(allowed.contains) &&
      (!exact || value.length == allowed.length),
  'unknown or missing field',
);
const shaPattern = r'sha256:[0-9a-f]{64}';
bool validSourceRef(String value) {
  if (value.isEmpty || value.length > 128 || value.startsWith('-'))
    return false;
  if (value == 'latest' || value == 'main' || value == 'local') return true;
  if (value.contains('..') ||
      value.startsWith('/') ||
      value.endsWith('/') ||
      RegExp(r'\s').hasMatch(value)) {
    return false;
  }
  return value.codeUnits.every((unit) => unit >= 32 && unit < 127) &&
      RegExp(r'^[A-Za-z0-9._/-]+$').hasMatch(value);
}

String? readSourceRef(Json config, Json frozen) {
  final top = config['sourceRef'];
  final nested = frozen['sourceRef'];
  String? ref;
  if (top is String && top.isNotEmpty) ref = top;
  if (nested is String && nested.isNotEmpty) {
    require(ref == null || ref == nested, 'frozen scope mismatch');
    ref ??= nested;
  }
  if (top != null || nested != null)
    require(ref != null && validSourceRef(ref), 'invalid sourceRef');
  return ref;
}

List<String> features(dynamic value) {
  require(value is List, 'invalid features');
  final list = (value as List).cast<String>();
  require(
    list.every((v) => matches(v, _featureKeyPattern)) &&
        list.toSet().length == list.length,
    'invalid features',
  );
  return list;
}

String specDigest(Json config) =>
    hashJson({...config}..remove('artifactPrefix'));
Json validateSpec(Json c) {
  require(
    c['schemaVersion'] == 2 && c['schemaVersion'] is int,
    'unsupported Build Spec version',
  );
  keys(c, {
    'schemaVersion',
    'tenantId',
    'appId',
    'platform',
    'targets',
    'commitSha',
    'sourceRef',
    'sourceRepo',
    'appProfile',
    'artifactPrefix',
    'frozenInputs',
    'appDisplayName',
    'appName',
    'appSlug',
    'tenantSlug',
    'applicationIdentifier',
    'androidApplicationId',
    'iosBundleId',
    'dartDefines',
    'storageProfileId',
    'storageProfileRevision',
    'signing',
    'packagingRevision',
    'brandResources',
    'assembly',
    'appConfiguration',
    'revisionManifest',
  });
  if (c.containsKey('revisionManifest')) {
    final manifest = c['revisionManifest'] as Json;
    keys(manifest, {
      'featureRevision',
      'shellRevision',
      'appearanceRevision',
      'resourceRevision',
    }, exact: true);
    require(
      manifest.entries.every(
        (entry) =>
            entry.value is int &&
            entry.value >= (entry.key == 'appearanceRevision' ? 0 : 1),
      ),
      'invalid revision manifest',
    );
  }
  final targets = (c['targets'] as List).cast<String>(),
      platform = c['platform'];
  final sorted = targets.toSet().toList()..sort();
  require(
    targets.isNotEmpty &&
        same(targets, sorted) &&
        targets.every(
          (t) =>
              (platform == 'android'
                      ? ['apk', 'aab']
                      : platform == 'ios'
                      ? ['ipa']
                      : [])
                  .contains(t),
        ),
    'invalid platform targets',
  );
  for (final key in ['tenantId', 'appId', 'storageProfileId']) {
    if (c.containsKey(key))
      require(
        matches(c[key], r'[1-9][0-9]*') &&
            BigInt.parse(c[key] as String) <=
                BigInt.parse('9223372036854775807'),
        'IDs must be canonical decimal strings',
      );
  }
  final f = c['frozenInputs'] as Json;
  keys(f, {
    'tenantId',
    'appId',
    'platform',
    'sourceRepo',
    'commitSha',
    'sourceRef',
    'flutterVersion',
    'fvmrc',
    'versionName',
    'buildNumber',
    'brandAssets',
    'builtinResources',
    'languages',
    'signingReference',
    'xcodeBuild',
    'iosComponentTargets',
    'nsh',
  });
  for (final key in [
    'tenantId',
    'appId',
    'sourceRepo',
    'commitSha',
    'platform',
  ]) {
    if (c.containsKey(key)) require(c[key] == f[key], 'frozen scope mismatch');
  }
  final sourceRef = readSourceRef(c, f);
  final commitSha = f['commitSha'];
  require(
    f['buildNumber'] is int &&
        f['buildNumber'] >= 1 &&
        f['buildNumber'] <= 2100000000 &&
        (sourceRef == null
            ? matches(commitSha, r'[0-9a-f]{40}')
            : commitSha == null ||
                  commitSha == '' ||
                  commitSha == sourceRef ||
                  matches(commitSha, r'[0-9a-fA-F]{40}')),
    'invalid frozen version or source',
  );
  require(
    matches(f['versionName'], r'[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}'),
    'invalid frozen version',
  );
  final catalog = (c['assembly'] as Json?)?['catalog'] as Json?;
  final isNsh = catalog != null &&
      catalog['schemaVersion'] == 2 &&
      catalog['runtime'] == 'nsh';
  if (isNsh) {
    require(f['flutterVersion'] == null, 'NSH freezes must not carry flutterVersion');
    require(f['fvmrc'] == null, 'NSH freezes must not carry fvmrc');
    final nsh = f['nsh'] as Json;
    keys(nsh, {
      'runtime',
      'toolchain',
      'lockfileDigest',
      'lockfileInventory',
      'catalogDigest',
      'registrationDigest',
      'localeFiles',
      'workflow',
    }, exact: true);
    require(nsh['runtime'] == 'nsh', 'invalid NSH runtime');
    require(matches(nsh['lockfileDigest'], shaPattern), 'invalid NSH lockfile digest');
    require(matches(nsh['catalogDigest'], shaPattern), 'invalid NSH catalog digest');
    require(matches(nsh['registrationDigest'], shaPattern), 'invalid NSH registration digest');
    for (final group in ['lockfileInventory', 'localeFiles']) {
      final values = nsh[group] as List;
      final paths = values.map((v) => v['path'] as String).toList();
      final sorted = paths.toSet().toList()..sort();
      require(same(paths, sorted), 'invalid NSH file inventory');
      for (final v in values) {
        keys(v as Json, {'path', 'sha256'}, exact: true);
        require(
          matches(v['sha256'], shaPattern) || matches(v['sha256'], r'[0-9a-f]{64}'),
          'invalid NSH file digest',
        );
      }
    }
    final workflow = nsh['workflow'] as Json;
    keys(workflow, {
      'repository',
      'repositoryId',
      'workflow',
      'gitRef',
      'approvedSha',
    }, exact: true);
    require(
      workflow['repositoryId'] is int &&
          (workflow['workflow'] as String).endsWith('.yml') &&
          matches(workflow['approvedSha'], r'[0-9a-f]{40}'),
      'invalid NSH workflow identity',
    );
  } else {
    require(
      matches(f['flutterVersion'], r'[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}'),
      'invalid frozen version',
    );
  }
  if (platform == 'ios') {
    final xcode = f['xcodeBuild'];
    require(
      sourceRef != null && (xcode == null || xcode == '') ||
          matches(xcode, r'[A-Za-z0-9]{1,32}'),
      'missing fixed Xcode build',
    );
  } else {
    require(
      f['xcodeBuild'] == null &&
          (f['iosComponentTargets'] == null ||
              (f['iosComponentTargets'] as Map).isEmpty),
      'iOS inputs on Android',
    );
  }
  if (f['fvmrc'] == null) {
    require(sourceRef != null, 'invalid fixed Flutter configuration');
  } else {
    final resource = f['fvmrc'] as Json;
    keys(resource, {'path', 'sha256'}, exact: true);
    require(
      resource['path'] == 'waterfowl/.fvmrc' &&
          ((sourceRef != null && resource['sha256'] == '') ||
              matches(resource['sha256'], r'[0-9a-f]{64}')),
      'invalid fixed Flutter configuration',
    );
  }
  require(
    matches(f['signingReference'], r'signing:[A-Za-z0-9:._-]{1,120}'),
    'invalid signing reference',
  );
  final components = (f['iosComponentTargets'] ?? <String, dynamic>{}) as Json;
  require(
    components.length <= 32 &&
        components.values.toSet().length == components.length &&
        components.entries.every(
          (e) =>
              matches(e.key, r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*') &&
              e.key.length <= 128 &&
              matches(e.value, r'[A-Za-z0-9_-]{1,128}') &&
              e.value != 'Runner',
        ),
    'invalid native component targets',
  );
  for (final group in ['brandAssets', 'builtinResources', 'languages']) {
    if (f[group] == null) {
      require(
        sourceRef != null && group != 'brandAssets',
        'invalid resource group',
      );
      continue;
    }
    final values = f[group] as List;
    final paths = values.map((v) => v['path'] as String).toList();
    final sorted = paths.toSet().toList()..sort();
    require(
      values.length >= (group == 'brandAssets' ? 1 : 0) &&
          values.length <= 256 &&
          same(paths, sorted),
      'invalid resource group',
    );
    for (final v in values) {
      keys(v as Json, {'path', 'sha256'}, exact: true);
      require(
        matches(v['path'], r'waterfowl/[A-Za-z0-9/._@-]+') &&
            (v['path'] as String).length <= 512 &&
            !(v['path'] as String)
                .split('/')
                .any((p) => ['', '.', '..'].contains(p)) &&
            matches(v['sha256'], r'[0-9a-f]{64}'),
        'invalid resource reference',
      );
    }
  }
  final brand = c['brandResources'] as List? ?? [];
  require(
    brand.isEmpty ||
        same(brand.map((i) => i['path']).toList(), [
          'waterfowl/.aviary-brand/icon.png',
          'waterfowl/.aviary-brand/launch.png',
        ]),
    'invalid frozen brand paths',
  );
  for (final item in brand) {
    keys(item as Json, {
      'resourceId',
      'revision',
      'path',
      'sha256',
      'contentBase64',
    }, exact: true);
    final bytes = base64.decode(item['contentBase64'] as String);
    require(
      bytes.isNotEmpty &&
          bytes.length <= 8388608 &&
          hashBytes(bytes) == item['sha256'],
      'frozen brand digest mismatch',
    );
  }
  final signing = c['signing'] as Json? ?? {};
  if (signing['source'] == 'tenant') {
    keys(signing, {
      'source',
      'versionId',
      'assetId',
      'version',
      'certificateSha256',
      'alias',
      'purpose',
      'distributionMethod',
      'teamId',
      'materials',
      'components',
    });
    require(
      matches(signing['certificateSha256'], r'[0-9a-f]{64}'),
      'invalid signing certificate',
    );
    if (platform == 'android') {
      require(
        (signing['purpose'] == 'direct' &&
                signing['distributionMethod'] == 'direct') ||
            (signing['purpose'] == 'play_upload' &&
                signing['distributionMethod'] == 'play'),
        'Android signing purpose mismatch',
      );
    } else {
      require(
        signing['purpose'] == 'apple_distribution' &&
            [
              'development',
              'ad-hoc',
              'enterprise',
              'app-store',
            ].contains(signing['distributionMethod']),
        'invalid Apple distribution',
      );
    }
  }
  validateNative(c);
  return c;
}

bool forbidden(dynamic value) {
  const banned = {
    'authorization',
    'ciphertext',
    'credential',
    'keystore',
    'password',
    'payloadciphertext',
    'privatekey',
    'secret',
    'token',
    'wrappeddek',
  };
  if (value is List) return value.any(forbidden);
  if (value is Map)
    return value.entries.any(
      (e) =>
          banned.contains(
            (e.key as String).toLowerCase().replaceAll(RegExp('[^a-z0-9]'), ''),
          ) ||
          forbidden(e.value),
    );
  return false;
}

void validateNative(Json c) {
  final a = c['assembly'] as Json;
  keys(a, {'revision', 'catalogDigest', 'catalog', 'selections'}, exact: true);
  require(
    a['revision'] is int && a['revision'] >= 1,
    'invalid assembly revision',
  );
  final catalog = a['catalog'] as Json;
  if (catalog['schemaVersion'] == 2 && catalog['runtime'] == 'nsh') {
    keys(catalog, {
      'schemaVersion',
      'sourceCommit',
      'runtime',
      'toolchain',
      'lockfileDigest',
      'presentations',
    }, exact: true);
    require(
      (readSourceRef(c, c['frozenInputs'] as Json) != null ||
              catalog['sourceCommit'] == c['commitSha']) &&
          matches(catalog['lockfileDigest'], shaPattern) &&
          c['frozenInputs']['nsh'] != null,
      'native NSH catalog source mismatch',
    );
  } else {
    keys(catalog, {
      'schemaVersion',
      'sourceCommit',
      'flutterVersion',
      'lockfileDigest',
      'presentations',
    }, exact: true);
    require(
      catalog['schemaVersion'] == 1 &&
          (readSourceRef(c, c['frozenInputs'] as Json) != null ||
              catalog['sourceCommit'] == c['commitSha']) &&
          catalog['flutterVersion'] == c['frozenInputs']['flutterVersion'] &&
          matches(catalog['lockfileDigest'], shaPattern),
      'native catalog source mismatch',
    );
  }
  require(
    hashJson(catalog) == a['catalogDigest'],
    'native catalog digest mismatch',
  );
  final selections = a['selections'] as List;
  require(
    selections.isNotEmpty && selections.length <= 256,
    'invalid native selections',
  );
  final selected = <String>{};
  for (final item in selections) {
    keys(item as Json, {'feature', 'presentation'}, exact: true);
    require(
      item.values.every((v) => matches(v, _featureKeyPattern)) &&
          selected.add(item['feature'] as String),
      'invalid native selection',
    );
    final implementations = (catalog['presentations'] as List).where(
      (p) =>
          p['feature'] == item['feature'] &&
          p['presentation'] == item['presentation'],
    );
    require(
      implementations.length == 1 &&
          (implementations.single['platforms'] as List).contains(c['platform']),
      'unsupported native implementation',
    );
  }
  if (c['appConfiguration'] == null)
    require(selected.contains('HOME'), 'native HOME implementation required');
  require(
    c['dartDefines']['SWAN_INTERNAL_BUILD'] == 'false',
    'product build cannot enable internal capabilities',
  );
  if (c['appConfiguration'] != null) validateAppConfiguration(c);
}
