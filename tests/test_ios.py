import io
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from buildbox import __main__, apple_archive, core, ios, material, sign


class AppleTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.app = self.root / "Runner.app"
        self.framework = self.app / "Frameworks/Test.framework"
        self.framework.mkdir(parents=True)
        self.ipa = self.root / "test.ipa"

    def test_framework_round_trip(self):
        versions = self.framework / "Versions"
        binary = versions / "A/Test"
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"executable")
        binary.chmod(0o755)
        (versions / "Current").symlink_to("A")
        (self.framework / "Test").symlink_to("Versions/Current/Test")
        ios.archive_app(self.app, self.ipa)
        sign.check_unsigned(self.ipa)
        app = apple_archive.extract_app(self.ipa, self.root / "out")
        link = app / "Frameworks/Test.framework/Test"
        self.assertTrue(link.is_symlink())
        self.assertTrue(os.access(link, os.X_OK))
        self.assertEqual(link.read_bytes(), b"executable")
        signed = self.root / "signed.ipa"
        ios.archive_app(app, signed)
        with ZipFile(signed) as archive:
            item = archive.getinfo("Payload/Runner.app/Frameworks/Test.framework/Test")
            self.assertTrue(stat.S_ISLNK(item.external_attr >> 16))
            self.assertEqual(archive.read(item), b"Versions/Current/Test")

    def test_unsafe_links(self):
        link = self.framework / "Test"
        for target in ("/etc/hosts", "../../outside", "Test", "missing", "."):
            with self.subTest(target=target), self.assertRaises(ValueError):
                link.symlink_to(target)
                ios.archive_app(self.app, self.ipa)
            link.unlink()

    def test_link_cannot_redirect_extraction(self):
        for index, target in enumerate(("/tmp", "../../..", "Other")):
            item = ZipInfo("Payload/Runner.app/Frameworks/Test.framework/link")
            item.external_attr = 0o120777 << 16
            with ZipFile(self.ipa, "w") as archive:
                archive.writestr(item, target)
                archive.writestr(item.filename + "/child", b"child")
            with self.assertRaises(ValueError):
                apple_archive.extract_app(self.ipa, self.root / str(index))
            if index < 2:
                with self.assertRaises(ValueError):
                    sign.check_unsigned(self.ipa)

    @patch("buildbox.apple_archive.run")
    def test_swift_support(self, run):
        self.assertEqual(apple_archive.swift_support(self.app, self.root), [])
        run.assert_not_called()
        name = "libswiftCore.dylib"
        embedded = self.framework.parent / name
        embedded.write_bytes(b"untrusted")
        trusted = self.root / "lib/swift/iphoneos" / name
        trusted.parent.mkdir(parents=True)
        trusted.write_bytes(b"trusted")
        run.side_effect = ["@rpath/" + name, "arm64", str(self.root / "bin/swiftc"), "arm64"]
        support = apple_archive.swift_support(self.app, self.root)
        ios.archive_app(self.app, self.ipa, support)
        with ZipFile(self.ipa) as archive:
            self.assertEqual(archive.read("SwiftSupport/iphoneos/" + name), b"trusted")
        self.assertEqual(run.call_args_list[0].args, ("xcrun", "otool", "-D", embedded))

    @patch("buildbox.apple_archive.run")
    def test_swift_thinning(self, run):
        name = "libswiftCore.dylib"
        (self.framework.parent / name).touch()
        source = self.root / "lib/swift-5.0/iphoneos" / name
        source.parent.mkdir(parents=True)
        source.touch()
        run.side_effect = ["@rpath/" + name, "arm64", str(self.root / "bin/swiftc"), "arm64 arm64e", ""]
        apple_archive.swift_support(self.app, self.root)
        run.assert_called_with(
            "xcrun", "lipo", source, "-thin", "arm64", "-output", self.root / "SwiftSupport" / name
        )

    @patch("buildbox.apple_archive.run")
    def test_swift_missing_runtime(self, run):
        name = "libswiftCore.dylib"
        (self.framework.parent / name).touch()
        run.side_effect = ["@rpath/" + name, "arm64", str(self.root / "bin/swiftc")]
        with self.assertRaisesRegex(ValueError, "missing Swift runtime"):
            apple_archive.swift_support(self.app, self.root)

    @patch("buildbox.ios.run")
    def test_unsigned_settings(self, run):
        project = self.root / "ios/Runner.xcodeproj/project.pbxproj"
        project.parent.mkdir(parents=True)
        objects = {
            "Runner": {"isa": "PBXNativeTarget", "name": "Runner", "buildConfigurationList": "list"},
            "list": {"isa": "XCConfigurationList", "buildConfigurations": ["Debug", "Release"]},
            "Debug": {"isa": "XCBuildConfiguration"},
            "Release": {
                "isa": "XCBuildConfiguration",
                "buildSettings": {"CODE_SIGN_ENTITLEMENTS": "Runner.entitlements"},
            },
        }
        run.return_value = plistlib.dumps({"objects": objects})
        config = {
            "applicationIdentifier": "com.example",
            "signing": {"teamId": "team"},
            "appDisplayName": "Test",
            "frozenInputs": {"versionName": "1", "buildNumber": 1},
        }
        podfile = self.root / "ios/Podfile"
        for initial in ("platform :ios", "post_install do |pods|\n  existing(pods)\nend\n"):
            podfile.write_text(initial)
            ios.configure(self.root, config)
            ios.configure(self.root, config)
            self.assertEqual(podfile.read_text().count("post_install"), 1)
            self.assertEqual(podfile.read_text().count("['CODE_SIGNING_ALLOWED'] = 'NO'"), 1)
            if "existing" in initial:
                self.assertIn("existing(pods)", podfile.read_text())
                self.assertIn("pods.pods_project", podfile.read_text())
        for name in ("Debug", "Release"):
            settings = plistlib.loads(project.read_bytes())["objects"][name]["buildSettings"]
            self.assertEqual(settings["CODE_SIGN_ENTITLEMENTS"], "")
            self.assertEqual(settings["CODE_SIGNING_ALLOWED"], "NO")

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_legacy_reexport_and_cleanup(self):
        if not core.run("openssl", "version").startswith(("OpenSSL 3", "OpenSSL 4")):
            self.skipTest("requires OpenSSL 3+")
        key, cert, original = [self.root / name for name in ("key", "cert", "identity.p12")]
        core.run(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=Test",
            "-keyout",
            key,
            "-out",
            cert,
        )
        core.run(
            "openssl",
            "pkcs12",
            "-export",
            "-in",
            cert,
            "-inkey",
            key,
            "-out",
            original,
            "-passout",
            "pass:fixture",
        )
        calls = []

        def security(*args, **kwargs):
            if args[0] != "security":
                return core.run(*args, **kwargs)
            calls.append(args)
            if args[1] == "import" and args[2] == original:
                raise RuntimeError("import failed")
            return '"/login chain" "/second"'

        with (
            patch("buildbox.ios.run", side_effect=security),
            self.assertRaisesRegex(RuntimeError, "sign failed"),
        ):
            with ios.keychain(self.root, original, {"password": "fixture"}, b"cert"):
                raise RuntimeError("sign failed")
        chain = self.root / "build.keychain-db"
        self.assertIn(("security", "set-keychain-settings", "-lut", "600", chain), calls)
        self.assertIn(
            ("security", "list-keychains", "-d", "user", "-s", chain, "/login chain", "/second"), calls
        )
        self.assertEqual(
            calls[-2], ("security", "list-keychains", "-d", "user", "-s", "/login chain", "/second")
        )
        self.assertEqual(calls[-1], ("security", "delete-keychain", chain))
        legacy = self.root / "legacy.p12"
        self.assertEqual([args[2] for args in calls if args[1] == "import"], [original, legacy])
        core.run("openssl", "pkcs12", "-legacy", "-in", legacy, "-passin", "pass:fixture", "-noout")
        credentials = {"password": "fixture"}
        self.assertEqual(
            material.apple_identity(original, credentials), material.apple_identity(legacy, credentials)
        )


class ContractTests(unittest.TestCase):
    def test_workflow(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        contract = (workflows / "contract.yml").read_text()
        self.assertIn("runs-on: macos-latest", contract)
        self.assertIn("pull_request", contract)
        self.assertIn("python -m unittest discover -s tests", contract)
        for workflow in workflows.glob("*.yml"):
            text = workflow.read_text()
            self.assertNotIn("pip install", text)
            self.assertNotIn("python3 -m", text)
            self.assertGreaterEqual(text.count("python-version: '3.13'"), text.count("actions/setup-python@"))

    def test_stdlib_failure_reporting(self):
        result = subprocess.run(
            [sys.executable, "-S", "-m", "buildbox", "finalize"],
            cwd=Path(__file__).resolve().parents[1] / "src",
            env={},
            capture_output=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"buildbox finalize failed", result.stderr)

    def test_safe_diagnostics(self):
        result = subprocess.CompletedProcess(
            [], 1, stderr=b"bad identity hidden-value secret-env\n::error::oops"
        )
        with patch("subprocess.run", return_value=result), self.assertRaises(RuntimeError) as caught:
            core.run("security", "import", "file", "-P", "hidden-value", env={"P12_PASSWORD": "secret-env"})
        detail = str(caught.exception)
        self.assertIn("bad identity", detail)
        for secret in ("hidden-value", "secret-env", "\n"):
            self.assertNotIn(secret, detail)
        self.assertNotIn("private", core.diagnostic("-----BEGIN PRIVATE KEY-----\nprivate"))
        output = io.StringIO()
        with (
            patch("buildbox.sign.sign", side_effect=core.ValidationError("wrong signing scope")),
            redirect_stderr(output),
        ):
            self.assertEqual(__main__.main(["sign", "ios"]), 1)
        self.assertIn("wrong signing scope", output.getvalue())
