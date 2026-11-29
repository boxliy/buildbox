import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:buildbox_tools/src/core.dart'
    show hashBytes, temporary, writeJson;
import 'package:test/test.dart';

part 'multipart_fixture.dart';

void main() {
  test('retries a chunk and refreshes only unfinished parts', () async {
    const size = 8388611;
    final bytes = Uint8List(size * 2 + 13)
      ..fillRange(0, size, 17)
      ..fillRange(size, size * 2, 213)
      ..fillRange(size * 2, size * 2 + 13, 47);
    var partTwo = 0;
    var urlRefresh = 0;
    await _withFixture(
      bytes,
      (fixture, request) async {
        final path = request.uri.path;
        switch (path) {
          case '$_multipart/init':
            expect(_bearer(request), 'Bearer $_oldToken');
            expect(await _jsonBody(request), {
              ...fixture.metadata,
              'partSize': size,
            });
            _reply(request, 200, {
              ...fixture.destination,
              'uploadId': 'fixture-upload',
              'partSize': size,
              'partCount': 3,
              'parts': [
                for (var number = 1; number <= 3; number++)
                  fixture.grant('/oss/$number', part: number),
              ],
            });
          case '/oss/1':
          case '/oss/2':
          case '/oss/refreshed/2':
          case '/oss/refreshed/3':
            final number = int.parse(request.uri.pathSegments.last);
            final content = await fixture.readPut(request);
            final expectedSize = number == 3 ? 13 : size;
            expect(content.length, expectedSize);
            expect(
              hashBytes(content),
              hashBytes(
                bytes.sublist(
                  (number - 1) * size,
                  (number - 1) * size + expectedSize,
                ),
              ),
            );
            final work = fixture.uploadWorkDirs.single;
            expect(File('$work/chunk').statSync().mode & 0x1ff, 0x180);
            final completed = File(
              '$work/completed.jsonl',
            ).readAsLinesSync().map(jsonDecode).toList();
            expect(completed, [
              for (var part = 1; part < number; part++)
                {'partNumber': part, 'etag': '"etag-$part"'},
            ]);
            if (path == '/oss/2') {
              partTwo++;
              _reply(request, partTwo == 1 ? 503 : 403, _privateBody);
            } else {
              request.response.headers.set('eTaG', '"etag-$number"');
              _reply(request, 200);
            }
          case '$_multipart/part-urls':
            expect(await _jsonBody(request), {
              'target': 'apk',
              'uploadId': 'fixture-upload',
              'partNumbers': [2, 3],
            });
            urlRefresh++;
            if (urlRefresh == 1) {
              expect(_bearer(request), 'Bearer $_oldToken');
              _reply(request, 401, _privateBody);
            } else {
              expect(_bearer(request), 'Bearer $_newToken');
              _reply(request, 200, {
                'target': 'apk',
                'objectKey': _objectKey,
                'uploadId': 'fixture-upload',
                'parts': [
                  fixture.grant('/oss/refreshed/2', part: 2),
                  fixture.grant('/oss/refreshed/3', part: 3),
                ],
              });
            }
          case '/oidc':
          case _exchange:
            await _oidc(request);
          case '$_multipart/complete':
            expect(_bearer(request), 'Bearer $_newToken');
            expect(await _jsonBody(request), {
              ...fixture.metadata,
              'uploadId': 'fixture-upload',
              'parts': [
                for (var part = 1; part <= 3; part++)
                  {'partNumber': part, 'etag': '"etag-$part"'},
              ],
            });
            expect(
              File('${fixture.uploadWorkDirs.single}/chunk').existsSync(),
              false,
            );
            _reply(request, 200, {
              ...fixture.destination,
              'byteSize': bytes.length,
              'etag': '"completed-etag"',
            });
          default:
            fail('unexpected multipart request');
        }
      },
      (fixture) async {
        expect((await fixture.run('request-upload')).exitCode, 0);
        expect(fixture.requests, isEmpty);
        final upload = await fixture.run('upload-oss');
        expect(upload.exitCode, 0, reason: '${upload.stderr}');
        expect(fixture.requests, [
          '$_multipart/init',
          '/oss/1',
          '/oss/2',
          '/oss/2',
          '$_multipart/part-urls',
          '/oidc',
          _exchange,
          '$_multipart/part-urls',
          '/oss/refreshed/2',
          '/oss/refreshed/3',
          '$_multipart/complete',
        ]);
        expect(fixture.transport, List.filled(5, 'Expect:|20|32768|60'));
        fixture.expectClean();
      },
      environment: {'BUILDBOX_MULTIPART_PART_SIZE_BYTES': '$size'},
    );
  });

  test('aborts an unfinished upload and removes its chunk', () async {
    await _withFixture(
      [1, 2, 3],
      (fixture, request) async {
        switch (request.uri.path) {
          case '$_multipart/init':
            expect(await _jsonBody(request), {
              ...fixture.metadata,
              'partSize': 16777216,
            });
            _reply(request, 200, {
              ...fixture.destination,
              'uploadId': 'fixture-upload',
              'partSize': 16777216,
              'partCount': 1,
              'parts': [fixture.grant('/oss/1', part: 1)],
            });
          case '/oss/1':
            expect(await fixture.readPut(request), fixture.bytes);
            _reply(request, 400, _privateBody);
          case '$_multipart/abort':
            expect(await _jsonBody(request), {
              'target': 'apk',
              'uploadId': 'fixture-upload',
            });
            expect(
              File('${fixture.uploadWorkDirs.single}/chunk').existsSync(),
              false,
            );
            _reply(request, 200, {
              'target': 'apk',
              'objectKey': _objectKey,
              'uploadId': 'fixture-upload',
              'aborted': true,
            });
          default:
            fail('unexpected abort request');
        }
      },
      (fixture) async {
        expect((await fixture.run('request-upload')).exitCode, 0);
        final upload = await fixture.run('upload-oss');
        expect(upload.exitCode, 1);
        expect(upload.stderr, contains('multipart part 1 failed (HTTP 400)'));
        expect(fixture.requests, [
          '$_multipart/init',
          '/oss/1',
          '$_multipart/abort',
        ]);
        fixture.expectClean();
      },
      environment: {'BUILDBOX_MULTIPART_THRESHOLD_BYTES': '0'},
    );
  });

  for (final fallback in [null, 404, 405]) {
    test('uses hardened legacy PUT (multipart response: $fallback)', () async {
      await _withFixture(
        [1, 2, 3],
        (fixture, request) async {
          switch (request.uri.path) {
            case '$_multipart/init':
              expect(await _jsonBody(request), {
                ...fixture.metadata,
                'partSize': 16777216,
              });
              _reply(request, fallback!, _privateBody);
            case _uploads:
              expect(await _jsonBody(request), fixture.metadata);
              _reply(request, 200, {
                ...fixture.destination,
                ...fixture.grant('/oss/legacy'),
              });
            case '/oss/legacy':
              expect(await fixture.readPut(request), fixture.bytes);
              _reply(request, 200, _privateBody);
            default:
              fail('unexpected legacy request');
          }
        },
        (fixture) async {
          expect((await fixture.run('request-upload')).exitCode, 0);
          final upload = await fixture.run('upload-oss');
          expect(upload.exitCode, 0, reason: '${upload.stderr}');
          expect(fixture.requests, [
            if (fallback != null) '$_multipart/init',
            _uploads,
            '/oss/legacy',
          ]);
          expect(fixture.transport, ['Expect:|7|12345|12']);
          fixture.expectClean();
        },
        environment: {
          'BUILDBOX_MULTIPART_THRESHOLD_BYTES': fallback == null ? '3' : '0',
          'BUILDBOX_CURL_CONNECT_TIMEOUT': '7',
          'BUILDBOX_CURL_SPEED_LIMIT': '12345',
          'BUILDBOX_CURL_SPEED_TIME': '12',
        },
      );
    });
  }

  for (final stillUnauthorized in [false, true]) {
    test(
      'refreshes a callback credential once (still 401: $stillUnauthorized)',
      () async {
        var callbacks = 0;
        Map<String, Object?>? original;
        await _withFixture(
          [1, 2, 3],
          (fixture, request) async {
            if (request.uri.path != _callback) {
              return _oidc(request);
            }
            final body = await _jsonBody(request);
            expect(body['status'], 'failed');
            if (callbacks++ == 0) {
              original = body;
              expect(_bearer(request), 'Bearer $_oldToken');
              _reply(request, 401, _privateBody);
            } else {
              expect(body, original);
              expect(_bearer(request), 'Bearer $_newToken');
              _reply(request, stillUnauthorized ? 401 : 204);
            }
          },
          (fixture) async {
            final result = await fixture.run('report-result', [
              'failed',
              'fixture failure',
            ]);
            expect(
              result.exitCode,
              stillUnauthorized ? 1 : 0,
              reason: '${result.stderr}',
            );
            expect(fixture.requests, [
              _callback,
              '/oidc',
              _exchange,
              _callback,
            ]);
            fixture.expectClean();
          },
        );
      },
    );
  }
}
