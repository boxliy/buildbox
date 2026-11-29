part of 'multipart_upload_test.dart';

const _uploads = '/api/v1/buildbox/runs/401/artifact-uploads';
const _multipart = '$_uploads/multipart';
const _callback = '/api/v1/buildbox/runs/401/callback';
const _exchange = '/api/v1/buildbox/auth/exchange';
const _objectKey = 'builds/fixture/apk.apk';
const _oldToken = 'fixture-expired-stage-token';
const _newToken = 'fixture-current-stage-token';
const _privateBody = 'fixture-private-response';

Future<Map<String, Object?>> _jsonBody(HttpRequest request) async =>
    (jsonDecode(await utf8.decoder.bind(request).join()) as Map)
        .cast<String, Object?>();

String? _bearer(HttpRequest request) =>
    request.headers.value(HttpHeaders.authorizationHeader);

void _reply(HttpRequest request, int status, [Object? body]) {
  request.response.statusCode = status;
  if (body != null) {
    request.response.headers.contentType = ContentType.json;
    request.response.write(jsonEncode(body));
  }
}

Future<void> _oidc(HttpRequest request) async {
  if (request.uri.path == '/oidc') {
    expect(request.uri.queryParameters['audience'], 'fixture-audience');
    expect(_bearer(request), 'bearer fixture-oidc-bearer');
    _reply(request, 200, {'value': 'fixture-oidc-jwt'});
  } else {
    expect(await _jsonBody(request), {
      'runId': '401',
      'stage': 'finalize',
      'oidcToken': 'fixture-oidc-jwt',
      'dispatchProof': '',
    });
    _reply(request, 200, {'token': _newToken, 'stage': 'finalize'});
  }
}

class _Fixture {
  _Fixture(this.root, this.server, this.bytes);

  final Directory root;
  final HttpServer server;
  final List<int> bytes;
  final requests = <String>[];
  final serverErrors = <String>[];
  late final Map<String, String> environment;

  String get state => '${root.path}/state';
  String get base => 'http://127.0.0.1:${server.port}';

  late final Map<String, Object?> metadata = {
    'target': 'apk',
    'fileName': 'apk.apk',
    'byteSize': bytes.length,
    'sha256': 'sha256:${hashBytes(bytes)}',
    'contentType': 'application/vnd.android.package-archive',
  };

  Map<String, Object?> get destination => {
    'target': 'apk',
    'objectKey': _objectKey,
    'contentType': metadata['contentType'],
  };

  Map<String, Object?> grant(String path, {int? part}) => {
    if (part != null) 'partNumber': part,
    'url': '$base$path?signature=fixture-private-signature',
    'headers': {'x-oss-meta-test': 'fixture-signed-header'},
  };

  Future<void> setup(Map<String, String> overrides) async {
    final artifact = File('$state/artifacts/swan-release.apk');
    await artifact.parent.create(recursive: true);
    await artifact.writeAsBytes(bytes);
    writeJson('$state/artifacts.json', [
      {...metadata, 'fileName': 'swan-release.apk', 'signMode': 'signed'},
    ]);
    writeJson('$state/sign-proof.json', {'signer': 'fixture-signer'});
    writeJson('$state/targets.json', ['apk']);
    await File(
      '$state/spec.env',
    ).writeAsString("BUILDBOX_TARGETS_JSON='$state/targets.json'\n");
    writeJson('${root.path}/event.json', {'inputs': {}});
    final realCurl = await Process.run('bash', ['-c', 'command -v curl']);
    expect(realCurl.exitCode, 0);
    final wrapper = File('${root.path}/curl');
    await wrapper.writeAsString(r'''#!/usr/bin/env bash
set -euo pipefail
args=()
transport=()
method=
while (( $# )); do
  case "$1" in
    --request)
      method=$2
      args+=("$1" "$2")
      shift 2
      ;;
    --header)
      if [[ "$2" == 'Expect:' ]]; then transport+=("$2"); fi
      args+=("$1" "$2")
      shift 2
      ;;
    --connect-timeout | --speed-limit | --speed-time)
      transport+=("$2")
      args+=("$1" "$2")
      shift 2
      ;;
    https://hawk.test/* | https://oidc.test/*)
      args+=("$FIXTURE_HTTP_BASE/${1#*://*/}")
      shift
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
if [[ "$method" == PUT ]]; then
  (IFS='|'; printf '%s\n' "${transport[*]}") >>"$FIXTURE_CURL_TRACE"
fi
exec "$FIXTURE_REAL_CURL" "${args[@]}"
''');
    expect((await Process.run('chmod', ['700', wrapper.path])).exitCode, 0);
    environment = {
      'PATH': '${root.path}:${Platform.environment['PATH']}',
      'FIXTURE_HTTP_BASE': base,
      'FIXTURE_CURL_TRACE': '${root.path}/transport.log',
      'FIXTURE_REAL_CURL': (realCurl.stdout as String).trim(),
      'BUILDBOX_RUN_ID': '401',
      'BUILDBOX_GITHUB_RUN_ID': '987654321',
      'BUILDBOX_STATE_DIR': state,
      'BUILDBOX_CURL_TIMEOUT': '10',
      'BUILDBOX_RETRY_DELAY': '0',
      'HAWK_BASE_URL': 'https://hawk.test',
      'HAWK_STAGE_TOKEN': _oldToken,
      'HAWK_CALLBACK_STAGE': 'finalize',
      'HAWK_OIDC_AUDIENCE': 'fixture-audience',
      'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'fixture-oidc-bearer',
      'ACTIONS_ID_TOKEN_REQUEST_URL': 'https://oidc.test/oidc?request=1',
      'GITHUB_EVENT_PATH': '${root.path}/event.json',
      ...overrides,
    };
  }

  Future<ProcessResult> run(
    String script, [
    List<String> args = const [],
  ]) async {
    final result = await Process.run(
      'scripts/$script',
      args,
      environment: environment,
      includeParentEnvironment: false,
    );
    expect(serverErrors, isEmpty);
    final logs = '${result.stdout}${result.stderr}';
    for (final secret in [
      _oldToken,
      _newToken,
      _privateBody,
      'fixture-private-signature',
      'https://hawk.test',
      base,
    ]) {
      expect(logs, isNot(contains(secret)));
    }
    return result;
  }

  List<String> get transport =>
      File('${root.path}/transport.log').readAsLinesSync();

  List<String> get uploadWorkDirs => Directory(state)
      .listSync()
      .whereType<Directory>()
      .map((entry) => entry.path)
      .where((path) => path.contains('/.oss-upload.'))
      .toList();

  void expectClean() {
    expect(uploadWorkDirs, isEmpty);
    expect(
      Directory(state).listSync().map((entry) => entry.path),
      everyElement(isNot(contains('/.finalize-env.'))),
    );
  }

  Future<List<int>> readPut(HttpRequest request) async {
    expect(request.method, 'PUT');
    expect(request.headers.value(HttpHeaders.expectHeader), isNull);
    expect(_bearer(request), isNull);
    expect(request.headers.value('x-oss-meta-test'), 'fixture-signed-header');
    final data = await request.fold(
      BytesBuilder(),
      (data, part) => data..add(part),
    );
    return data.takeBytes();
  }
}

Future<void> _withFixture(
  List<int> bytes,
  Future<void> Function(_Fixture, HttpRequest) respond,
  Future<void> Function(_Fixture) verify, {
  Map<String, String> environment = const {},
}) => temporary('buildbox-multipart-', (root) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final fixture = _Fixture(root, server, bytes);
  try {
    await fixture.setup(environment);
    server.listen((request) async {
      fixture.requests.add(request.uri.path);
      try {
        await respond(fixture, request);
      } catch (error) {
        fixture.serverErrors.add(error.toString());
        request.response.statusCode = 500;
      } finally {
        await request.response.close();
      }
    });
    await verify(fixture);
  } finally {
    await server.close(force: true);
  }
});
