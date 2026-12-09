import 'dart:io';
import 'core.dart';
import 'spec.dart';

Future<void> verifySourceCatalog(String specPath, String checkout) async {
  final spec = readJson(specPath),
      config = validateSpec(spec['config'] as Json);
  require(
    specDigest(config) == spec['specHash'],
    'prepared Spec digest mismatch',
  );
  final commit = (await tool([
    'git',
    '-C',
    checkout,
    'rev-parse',
    'HEAD',
  ])).trim();
  final sourceRef = readSourceRef(config, config['frozenInputs'] as Json);
  if (sourceRef != null) {
    require(
      RegExp(r'^[0-9a-fA-F]{40}$').hasMatch(commit),
      'build checkout has no commit',
    );
    return;
  }
  require(
    commit == config['commitSha'],
    'build checkout is not frozen source commit',
  );
  final assembly = config['assembly'] as Json;
  final frozenCatalog = assembly['catalog'] as Json;
  if (frozenCatalog['schemaVersion'] == 2 && frozenCatalog['runtime'] == 'nsh') {
    final envelope = <String, dynamic>{
      'catalog': frozenCatalog,
      'digest': assembly['catalogDigest'],
    };
    final tmp = File('${checkout}/.buildbox-catalog-envelope.json');
    writeJson(tmp.path, envelope);
    await tool([
      'bash',
      '-lc',
      "cd '$checkout/waterfowl' && CARGO_BUILD_JOBS=2 cargo run --locked -q -p swan_build -- verify-source-catalog --repo '$checkout' --revision '$commit' --catalog '${tmp.path}'",
    ]);
    return;
  }
  // Application-source code executes only in the credential-free compile job.
  final output = await tool([
    Platform.resolvedExecutable,
    'run',
    '$checkout/waterfowl/tools/swan_build/bin/export_catalog.dart',
    '--repo',
    checkout,
    '--revision',
    commit,
  ]);
  final catalog = (strictJson(output) as Json)['catalog'];
  require(
    same(catalog, assembly['catalog']) &&
        hashJson(catalog) == assembly['catalogDigest'],
    'catalog differs from exact source commit',
  );
  require(
    'sha256:${hashBytes(File('$checkout/waterfowl/pubspec.lock').readAsBytesSync())}' ==
        catalog['lockfileDigest'],
    'dependency lockfile differs from frozen source',
  );
}
