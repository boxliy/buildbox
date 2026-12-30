import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from zipfile import ZipFile, ZipInfo

from buildbox import artifacts, build, core, ios, material, prepare, sign, spec
from buildbox.hawk import Hawk

FIXTURES = Path(__file__).parent / "fixtures"


class Workspace(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.spec = core.read(FIXTURES / "build-spec-apk.json")
        self.config = self.spec["config"]
        environment = patch.dict(
            os.environ,
            RUNNER_TEMP=directory.name,
            GITHUB_WORKSPACE=directory.name,
            BUILDBOX_RUN_ID="401",
            BUILDBOX_GITHUB_RUN_ID="123",
            BUILD_RUN_IDS="",
            ALLOWED_SOURCE="boxliy/aviary",
            GITHUB_OUTPUT=str(self.root / "output"),
            PREPARE_RESULT="success",
            COMPILE_RESULT="success",
            SIGN_RESULT="success",
        )
        environment.start()
        self.addCleanup(environment.stop)


class SpecTests(Workspace):
    def test_shared_vectors(self):
        for vector in core.read(FIXTURES / "canonical_vectors.json"):
            data = core.parse(vector["json"])
            self.assertEqual(core.canonical(data), vector["canonical"])
            self.assertEqual(core.digest(data), vector["sha256"])
        vector = core.read(FIXTURES / "build_spec_v2_identity.json")
        self.assertEqual(spec.identity(vector["input"]), vector["sha256"])

    def test_strict_json(self):
        for text in ['{"x":1,"x":2}', "NaN", "1e500", "9223372036854775808"]:
            with self.assertRaises(ValueError):
                core.parse(text)

    def test_both_fixture_hashes(self):
        for target in ("apk", "aab"):
            document = core.read(FIXTURES / f"build-spec-{target}.json")
            spec.validate(document, document["runId"])
            document["config"]["appDisplayName"] = "Changed"
            with self.assertRaises(ValueError):
                spec.validate(document, document["runId"])

    def test_invalid_scope(self):
        for change in [
            dict(runId="400"),
            dict(targets=["ipa"]),
            dict(uploads=[{}]),
            dict(sourceRepo="other/source"),
        ]:
            with self.assertRaises(ValueError):
                spec.validate(dict(self.spec, **change), "401")

    def test_reject_unsafe_config(self):
        for change in [
            dict(artifactPackaging="tar"),
            dict(artifactPackaging={"mode": "raw"}),
            dict(artifactPackagingMode="raw"),
            dict(packagingMode="raw"),
            dict(swanConfig={}),
            dict(sourceRef="../../bad"),
            dict(dartDefines={"token": "secret"}),
            dict(targets=["apk", "aab"]),
            dict(appProfile={"private_key": "x"}),
        ]:
            updated = dict(self.config, **change)
            with self.assertRaises(ValueError):
                spec.validate(
                    dict(
                        self.spec, config=updated, targets=updated["targets"], specHash=spec.identity(updated)
                    ),
                    "401",
                )

    def test_app_export_and_home_validation(self):
        digest = "sha256:" + "b" * 64
        theme = dict(
            featureKey="HOME", presentationKey="PLUME", digest=digest, kind="builtinDefault", assets=[]
        )
        app = dict(
            configurationRevision=1,
            commonSnapshotDigest=digest,
            identity={"platform": "android"},
            permissions=[],
            signing={},
            targetFacts={},
            targets=self.config["targets"],
            digests=dict.fromkeys(("source", "resource", "catalog", "capability"), digest),
            explicitEnabledFeatures=["HOME"],
            dependencyFeatures=[],
            resolvedFeatures=["HOME"],
            themes=[theme],
            bindings=[dict(featureKey="HOME", presentationKey="PLUME", theme=theme, themeDigest=digest)],
            shell=dict(
                startupFeature="HOME",
                personalCenter=[],
                home=dict(configured=False, revision=0, items=[]),
                appBar=[dict(featureKey="HOME", label="Hello", order=1, visible=True)],
            ),
        )
        self.config.update(appConfiguration=app, artifactPackaging="raw")
        self.spec["specHash"] = spec.identity(self.config)
        spec.validate(self.spec, "401")
        spec.export(self.spec, "a" * 40, core.state(), self.root)
        self.assertEqual(list(core.state().iterdir()), [core.state() / "spec.json"])
        document = core.read(core.state() / "spec.json")
        self.assertNotIn("callbackUrl", document)
        self.assertEqual(document["config"]["appConfiguration"], app)
        self.assertNotIn("config", core.read(self.root / "sign.json"))
        self.assertEqual(core.read(self.root / "sign.json")["packagingMode"], "raw")
        app["shell"]["home"]["items"].append(dict(featureKey="HOME", tier="primary", sortOrder=0))
        with self.assertRaises(ValueError):
            spec.validate_app(self.config)

    @patch("buildbox.build.shutil.copyfile")
    @patch("buildbox.build.shutil.which", return_value="/bin/flutter")
    @patch("buildbox.build.run", return_value='{"frameworkVersion":"3.47.4"}')
    def test_flutter_defines_from_spec(self, run, which, copy):
        config = dict(self.config, sourceRef="main")
        expected = config["dartDefines"].copy()
        build.flutter_build(config, "1" * 40, "3.47.4", self.root)
        self.assertEqual(core.read(core.state() / "defines.json"), expected)
        config["appConfiguration"] = {"configurationRevision": 2}
        build.flutter_build(config, "1" * 40, "3.47.4", self.root)
        expected["SWAN_CONFIG_JSON"] = core.canonical(config["appConfiguration"])
        self.assertEqual(core.read(core.state() / "defines.json"), expected)

    @patch("buildbox.prepare.run", return_value="1" * 40)
    def test_local_is_a_remote_ref(self, run):
        prepare.checkout("boxliy/aviary", "local")
        self.assertIn(
            ("git", "fetch", "--depth=1", "--no-tags", "https://github.com/boxliy/aviary.git", "local"),
            [call.args for call in run.call_args_list],
        )

    def test_requested_chunk(self):
        for ids in ("402,401", "401,401", "401,wrong", "401," + ",".join(map(str, range(20)))):
            with patch.dict(os.environ, BUILD_RUN_IDS=ids), self.assertRaises(ValueError):
                prepare.requested()

    @patch("buildbox.prepare.Hawk")
    @patch("buildbox.prepare.checkout", return_value="1" * 40)
    @patch("buildbox.prepare.run")
    def test_chunk_isolates_failed_sibling(self, run, checkout, hawk):
        os.environ["BUILD_RUN_IDS"] = "401,402"
        hawk.return_value.call.side_effect = [self.spec, {}, RuntimeError()]
        prepare.prepare()
        self.assertIn('failed_matrix=[{"build_run_id":"402"}]', (self.root / "output").read_text())
        self.assertTrue((self.root / "sign-input/401/sign.json").is_file())
        self.assertEqual(checkout.call_count, 1)

    def test_dependency_discovery(self):
        (self.root / "pubspec.yaml").write_text(
            "homepage: https://github.com/boxliy/site\nurl: git@github.com:boxliy/nib.git\n"
        )
        self.assertEqual(prepare.dependencies(self.root), ["nib"])

    def test_credential_free_build(self):
        with patch.dict(os.environ, ACTIONS_ID_TOKEN_REQUEST_TOKEN="x"), self.assertRaises(ValueError):
            build.build("android")

    def test_frozen_resources(self):
        frozen = self.config["frozenInputs"]
        for change in (
            {"fvmrc": {"path": "../escape", "sha256": "a" * 64}},
            {"unknown": True},
            {"brandAssets": [{"path": "waterfowl/../private", "sha256": "a" * 64}]},
        ):
            with self.assertRaises(ValueError):
                spec.frozen_inputs(dict(self.config, frozenInputs=dict(frozen, **change)), None)

    @patch("buildbox.build.run", return_value="b" * 40)
    def test_checkout_drift(self, run):
        spec.export(self.spec, "1" * 40, core.state(), self.root)
        with self.assertRaisesRegex(ValueError, "modified checkout"):
            build.build("android")

    @patch("buildbox.sign.Hawk")
    @patch("buildbox.sign.sign_android")
    @patch("buildbox.build.flutter_build")
    @patch("buildbox.build.run", side_effect=["1" * 40, ""])
    def test_compile_sign_boundary(self, run, compiler, signer, hawk):
        def compile_fixture(config, commit, version, destination):
            for target in config["targets"]:
                with ZipFile(destination / f"swan-release.{target}", "w") as archive:
                    archive.writestr("entry", b"unsigned")

        def sign_fixture(path, destination, metadata, material, private):
            destination.write_bytes(b"signed")
            return {}

        compiler.side_effect = compile_fixture
        signer.side_effect = sign_fixture
        spec.export(self.spec, "1" * 40, core.state(), core.state())
        build.build("android")
        context = core.read(core.state() / "sign.json")
        metadata = dict(context, versionId="10", certificateSha256="c" * 64)
        hawk.return_value.call.return_value = dict(metadata=metadata, material={})
        sign.sign("android")
        calls = hawk.return_value.call.call_args_list
        self.assertEqual(
            [call.args[0] for call in calls], ["signing-material", "signing-proofs", "signing-proofs"]
        )
        proof = core.read(core.state() / "sign-proof.json")
        self.assertEqual([item["target"] for item in proof["artifacts"]], ["aab", "apk"])
        self.assertEqual(proof["artifacts"][0]["sha256"], "sha256:" + calls[1].args[1]["sha256"])

    def test_native_capabilities(self):
        build.android_manifest(self.root, self.config)
        text = (self.root / "android/app/src/release/AndroidManifest.xml").read_text()
        self.assertIn("com.example-alpha", text)
        self.assertIn("USE_BIOMETRIC", text)
        self.assertNotIn("permission.CAMERA", text)


class ArtifactTests(Workspace):
    def setUp(self):
        super().setUp()
        self.config["targets"] = ["apk"]
        spec.export(self.spec, "b" * 40, self.root, core.state())
        self.context = core.read(core.state() / "sign.json")
        self.path = core.state() / "artifacts/swan-release.apk"
        self.path.parent.mkdir()
        self.path.write_bytes(b"signed package")
        self.proof = dict(artifacts.describe(self.path, "apk"), certificateSha256="c" * 64)
        core.write(
            core.state() / "sign-proof.json",
            dict(runId="401", specHash=self.spec["specHash"], artifacts=[self.proof]),
        )

    def test_default_bundle(self):
        path, info = artifacts.package(self.path, self.context, self.proof)
        self.assertEqual(info["contentType"], "application/zip")
        with ZipFile(path) as archive:
            self.assertEqual(archive.namelist(), ["manifest.yml", self.path.name])
            manifest = core.parse(archive.read("manifest.yml"))
            self.assertEqual(manifest["sourceCommit"], "b" * 40)
            self.assertEqual(manifest["buildRunId"], "401")
            self.assertEqual(manifest["artifacts"][0]["sha256"], core.checksum(self.path))
            self.assertEqual(manifest["artifacts"][0]["signing"]["certSha256"], "c" * 64)
            self.assertEqual(archive.read(self.path.name), self.path.read_bytes())

    @patch("buildbox.artifacts.put")
    def test_raw_receipt(self, put):
        core.write(core.state() / "sign.json", dict(self.context, packagingMode="raw"))
        client = Mock()
        (receipt,) = artifacts.upload(client)
        self.assertEqual(receipt["objectKey"], self.spec["artifactPrefix"] + "apk.apk")
        self.assertEqual(receipt["sha256"], self.proof["sha256"])
        self.assertEqual(receipt["contentType"], "application/vnd.android.package-archive")
        self.assertEqual(put.call_count, 1)

    def test_modified_bytes_rejected(self):
        self.path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            artifacts.upload(Mock())

    @patch("buildbox.artifacts.put")
    @patch("buildbox.artifacts.Hawk")
    def test_bundle_receipt_and_callbacks(self, hawk, put):
        artifacts.finalize()
        running, grant, succeeded = hawk.return_value.call.call_args_list
        self.assertEqual(running.args[1]["status"], "running")
        self.assertEqual(grant.args[1]["fileName"], "apk.apk.zip")
        (receipt,) = succeeded.args[1]["artifacts"]
        self.assertEqual(receipt["sha256"], grant.args[1]["sha256"])
        self.assertNotEqual(receipt["sha256"], self.proof["sha256"])
        self.assertTrue(receipt["objectKey"].endswith("/apk.apk.zip"))
        self.assertEqual(succeeded.args[1]["status"], "succeeded")

    @patch("buildbox.artifacts.Hawk")
    def test_missing_restore_reports_failure(self, hawk):
        self.path.unlink()
        with self.assertRaises(ValueError):
            artifacts.finalize()
        self.assertEqual(hawk.return_value.call.call_args.args[1]["status"], "failed")

    @patch("buildbox.artifacts.Hawk")
    def test_cancellation_without_artifacts(self, hawk):
        os.environ["PREPARE_RESULT"] = "cancelled"
        artifacts.finalize()
        self.assertIn("cancelled", hawk.return_value.call.call_args.args[1]["errorMessage"])

    @patch("buildbox.artifacts.put")
    def test_multipart_refresh_and_complete(self, put):
        client = Mock()
        size = 8 * artifacts.MIB
        parts = [dict(partNumber=1), dict(partNumber=2)]
        client.call.side_effect = [
            dict(uploadId="id", partSize=size, partCount=2, parts=parts),
            dict(parts=parts[1:]),
            {},
        ]
        put.side_effect = ["first", HTTPError("", 403, "", {}, io.BytesIO()), "last"]
        body = dict(target="apk", byteSize=size + 1, contentType="application/zip")
        artifacts.multipart(client, io.BytesIO(b"a" * (size + 1)), body)
        client.call.assert_any_call(
            "artifact-uploads/multipart/part-urls",
            dict(target="apk", uploadId="id", contentType="application/zip", partNumbers=[2]),
        )
        self.assertEqual(
            client.call.call_args.args[1]["parts"],
            [dict(partNumber=1, etag="first"), dict(partNumber=2, etag="last")],
        )

    def test_multipart_abort_no_legacy_fallback(self):
        client = Mock()
        client.call.return_value = dict(uploadId="id", partSize=1)
        body = dict(target="ipa", byteSize=1, contentType="application/zip")
        with self.assertRaises(ValueError):
            artifacts.multipart(client, io.BytesIO(), body)
        client.call.assert_called_with(
            "artifact-uploads/multipart/abort",
            dict(target="ipa", uploadId="id", contentType="application/zip"),
        )
        client.call.side_effect = HTTPError("", 404, "", {}, io.BytesIO())
        self.addCleanup(client.call.side_effect.close)
        with self.assertRaises(HTTPError):
            artifacts.multipart(client, io.BytesIO(), body)
        self.assertEqual(client.call.call_count, 3)


class SigningTests(Workspace):
    def test_apk_marker_only_applies_to_apks(self):
        for target in ("aab", "ipa", "apk"):
            path = self.root / f"input.{target}"
            with ZipFile(path, "w") as archive:
                archive.writestr("asset", b"APK Sig Block 42")
            if target == "apk":
                with self.assertRaisesRegex(ValueError, "already signed APK"):
                    sign.check_unsigned(path)
            else:
                sign.check_unsigned(path)

    def test_unsigned_gate(self):
        path = self.root / "input.apk"
        for name in ("../bad", "META-INF/OLD.RSA", "Payload/Test.app/embedded.mobileprovision", "link"):
            with ZipFile(path, "w") as archive:
                info = ZipInfo(name)
                if name == "link":
                    info.external_attr = 0o120777 << 16
                archive.writestr(info, b"x")
            with self.assertRaises(ValueError):
                sign.check_unsigned(path)

    @patch("buildbox.sign.run", return_value="package: name='com.test' versionCode='1' versionName='1.0.0'")
    def test_apk_identity(self, run):
        metadata = dict(applicationIdentifier="com.test", buildNumber=1, versionName="1.0.0")
        sign.android_identity(Path("test.apk"), metadata)
        with self.assertRaises(ValueError):
            sign.android_identity(Path("test.apk"), dict(metadata, buildNumber=2))

    def test_ios_profile(self):
        metadata = dict(
            teamId="TEAM",
            applicationIdentifier="com.test",
            certificateSha256="a" * 64,
            distributionMethod="development",
        )
        permissions = {
            "application-identifier": "TEAM.com.test",
            "com.apple.developer.team-identifier": "TEAM",
            "get-task-allow": True,
        }
        profile = dict(
            teamId="TEAM",
            certificateSha256s=["a" * 64],
            distributionMethod="development",
            entitlements=permissions,
        )
        self.assertEqual(ios.entitlements(profile, metadata), permissions)
        with self.assertRaises(ValueError):
            ios.entitlements(profile, dict(metadata, distributionMethod="enterprise"))

    def test_localized_privacy(self):
        metadata = dict(
            source="tenant",
            defaultLocale="en",
            deviceCapabilities=[
                dict(key="location.background", purposes=[dict(locale="en", description="Track routes")])
            ],
        )
        projected = ios.privacy(metadata, "fr")
        self.assertEqual(projected["NSLocationWhenInUseUsageDescription"], "Track routes")
        metadata["deviceCapabilities"][0]["purposes"].clear()
        with self.assertRaises(ValueError):
            ios.privacy(metadata, "en")

    @patch("buildbox.material.Hawk")
    def test_invalid_material_redacted(self, hawk):
        os.environ.update(VALIDATION_ID="v1", VALIDATOR_SHA="f" * 40)
        client = hawk.return_value
        client.identity = "v1"
        client.call.return_value = dict(
            schemaVersion=1,
            validationId="v1",
            tenantId="1",
            assetId="2",
            versionId="3",
            kind="android_keystore",
            toolchainSha="f" * 40,
            material={"containerBase64": "!!", "password": "hidden"},
            expected={},
        )
        self.assertEqual(material.validate_material(), 2)
        result = client.call.call_args.args[1]
        self.assertEqual(result["status"], "invalid")
        self.assertNotIn("hidden", core.canonical(result))

    def generate_key(self, alias, days):
        store = self.root / "store.jks"
        env = dict(STORE_PASSWORD="fixture-only")
        core.run(
            "keytool",
            "-genkeypair",
            "-alias",
            alias,
            "-keystore",
            store,
            "-storepass:env",
            "STORE_PASSWORD",
            "-dname",
            "CN=Fixture",
            "-keyalg",
            "EC",
            "-validity",
            str(days),
            env=env,
        )
        return store, {"password": env["STORE_PASSWORD"]}

    @unittest.skipUnless(shutil.which("keytool") and shutil.which("openssl"), "requires JDK and OpenSSL")
    def test_real_android_key(self):
        store, credentials = self.generate_key("test", 3)
        result = material.validate_android(store, credentials, {})
        self.assertTrue(result["aliases"][0]["signingCapable"])

    @unittest.skipUnless(shutil.which("keytool") and shutil.which("openssl"), "requires JDK and OpenSSL")
    def test_android_multiple_aliases(self):
        self.generate_key("active", 3)
        store, credentials = self.generate_key("other", 7)
        result = material.validate_android(store, credentials, {"alias": "active"})
        entries = {item["alias"]: item for item in result["aliases"]}
        self.assertEqual(set(entries), {"active", "other"})
        for name, entry in entries.items():
            self.assertEqual(entry["signingCapable"], name == "active")
            self.assertEqual(entry["algorithm"], "EC")
            self.assertEqual(entry["purpose"], "signing")
            self.assertRegex(entry["certificateSha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(entry["notBefore"].endswith("Z"))
            self.assertTrue(entry["expiresAt"].endswith("Z"))
        self.assertNotEqual(entries["active"]["certificateSha256"], entries["other"]["certificateSha256"])
        self.assertEqual(result["expiresAt"], entries["active"]["expiresAt"])
        self.assertLess(result["expiresAt"], entries["other"]["expiresAt"])

    @patch("buildbox.hawk.request")
    def test_stage_binding(self, request):
        event = self.root / "event.json"
        core.write(event, {"inputs": {"dispatch_proof": "a" * 64}})
        os.environ.update(
            GITHUB_EVENT_PATH=str(event),
            HAWK_BASE_URL="https://hawk.example",
            HAWK_OIDC_AUDIENCE="test",
            ACTIONS_ID_TOKEN_REQUEST_TOKEN="fake",
            ACTIONS_ID_TOKEN_REQUEST_URL="https://issuer.example",
        )
        request.side_effect = [{"value": "fake"}, {"stage": "prepare", "token": "wrong"}]
        with self.assertRaises(ValueError):
            Hawk("401", "sign")
