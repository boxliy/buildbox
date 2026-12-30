# Aviary buildbox

Buildbox executes frozen build specs dispatched by Hawk. Each dispatch includes
`build_run_id` and a one-time `dispatch_proof`. For a chunk, `build_run_ids`
lists up to 20 unique run IDs, starting with `build_run_id`.
A GitHub success alone never authorizes a download.

## Execution and trust

The build caller uses `@main` for prepare, sign and finalize. Configure Hawk's
`server.build.oidc` in ref mode with `stageRef` set to `refs/heads/main` and
caller and stage SHA pins unset. GitHub's repository and owner **numeric IDs**,
workflow path, ref, dispatch event, run ID and first run attempt must match.
Python tools remain pinned to a full commit SHA. Signing-material validation
uses separate trust: its reusable workflow SHA and `validator_sha` must both
match Hawk's toolchain SHA.
Direct GitHub reruns cannot claim a fresh attempt; prepare a new attempt through Hawk instead.

| Stage | Authority | Work |
| --- | --- | --- |
| prepare | OIDC → short prepare credential | Read the frozen Spec; obtain exact source with a repository-scoped GitHub App token |
| compile | No OIDC, Hawk, storage or signing credential | Validate inputs, generate Swan assets, compile unsigned APK/AAB or device app |
| sign | OIDC → short sign credential | Retrieve the fixed signing version; verify identity/version; sign and attest exact bytes |
| finalize | OIDC → short finalize credential | Request target-specific PUT authorization, upload, report receipt |

Runners and workspaces are separate; compile caches are not shared with signing.
Source checkout uses `persist-credentials: false`. No application-provided script
runs in the signing job. Credentials, keystores, profiles and presigned URLs are
never job artifacts. Use a private caller for private source and outputs. Prepare
reads source with `BUILDBOX_SOURCE_TOKEN` or a short-lived GitHub App token and
mirrors detected `boxliy` Git dependencies inside the checkout `.git` directory
so compile can resolve them without credentials.

Required operator configuration (do not add secret values to this repository):

- Secrets `HAWK_BASE_URL`, `HAWK_OIDC_AUDIENCE`.
- Optional variable `AVIARY_SOURCE_REPOSITORY` (defaults to `boxliy/aviary`).
  Optional variable `AVIARY_SOURCE_APP_ID` and secret `AVIARY_SOURCE_APP_PRIVATE_KEY`
  mint a read-only source token. Secret `BUILDBOX_SOURCE_TOKEN` is the fallback
  source credential and, when set, supplies access to dependency mirrors.
- Hawk dispatch credentials, numeric repository identity and approved workflow
  refs; OIDC stage signing secret and fixed GitHub issuer/JWKS trust.
- App packaging inputs, an active fixed signing version and published storage
  binding in Hawk. Missing configuration fails closed.

## Python executor

Buildbox is one Python 3.10+ package with no runtime Python dependencies.
Install it with `python -m pip install .` and run `buildbox --help`, or run
`python -m buildbox` from `src/` as the workflows do. For local checks:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m buildbox spec-identity tests/fixtures/build-spec-apk.json
```

The JDK and OpenSSL enable a real keystore validation test. Product compilation
requires the selected Flutter SDK or the pinned Rust/NSH tools and the platform
SDK. Apple signing and provisioning checks require macOS. No separate Dart SDK
or dependency resolution is needed for Buildbox itself.

`requested-runs` validates up to 20 run IDs independently of `prepare`, so a
shared checkout failure can still be reported for each run. Prepare checks the
Hawk spec hash (canonical config excluding `artifactPrefix`), source scope,
platform, target set, catalog and frozen inputs. The resolved Git commit and
configuration travel to compile in `spec.json`. Flutter builds read `dartDefines`
and, when present, `appConfiguration` for `SWAN_CONFIG_JSON` from that verified spec. Only the minimal
identity and packaging context travels to signing and finalize in `sign.json`.

`build android` and `build ios` run the source-owned Swan assembly tools only on
credential-free runners. `sign android` and `sign ios` verify unsigned archives,
identity, version and signer before submitting raw package proofs. The separate
`validate-material` command exchanges a validation-only credential, validates
one keystore, identity or profile and reports public metadata to Hawk.

## Artifact transport

Set `config.artifactPackaging` to `bundle` (default) or `raw` before hashing
the spec. The mode applies to each target independently. The finalizer checks
signed bytes against the proof before requesting any upload grant.

- `bundle`: `<target>.<target>.zip` contains `swan-release.<target>` and
  `manifest.yml` at its root. The manifest uses YAML's JSON-compatible syntax,
  schema version 1, the actual `sourceCommit`, platform, application identifier,
  version, build and run numbers, creation timestamp, and a payload record with
  path, MIME type, size, SHA-256 and signing certificate SHA-256. Consumers must
  accept `sourceCommit` and ignore future additional metadata before rollout.
- `raw`: `<target>.<target>` contains the signed APK, AAB or IPA directly.

The upload grant and success callback describe the bytes actually sent. Above
`BUILDBOX_MULTIPART_THRESHOLD_BYTES` (default 16 MiB), finalize uses multipart
init, part PUTs and completion. `BUILDBOX_MULTIPART_PART_SIZE_BYTES` accepts
8–16 MiB. Expired grants can be refreshed; failed transfers are aborted, never
silently downgraded. Cancellation and failure callbacks need no artifact files.

See `PRIVATE_EXECUTOR.md` for the caller trust and pin rotation procedure.
