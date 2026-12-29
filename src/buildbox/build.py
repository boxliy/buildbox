import os
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as xml

from . import ios
from .artifacts import describe
from .core import canonical, checksum, parse, read, require, run, run_id, source, state, temp, write
from .prepare import toolchain
from .spec import identifier, validate


def mirrors(root):
    count = 0
    for path in (root / ".git/buildbox-mirrors/boxliy").glob("*.git"):
        for prefix in (
            "https://github.com/",
            "git@github.com:",
            "ssh://git@github.com/",
            "ssh://git@github.com:22/",
        ):
            for name in (path.name, path.stem):
                os.environ[f"GIT_CONFIG_KEY_{count}"] = f"url.{path.as_uri()}.insteadOf"
                os.environ[f"GIT_CONFIG_VALUE_{count}"] = f"{prefix}boxliy/{name}"
                count += 1
    os.environ["GIT_CONFIG_COUNT"] = str(count)


def android_manifest(app, config):
    permissions = {
        "bluetooth.scan": ["BLUETOOTH:30", "BLUETOOTH_ADMIN:30", "BLUETOOTH_SCAN", "ACCESS_FINE_LOCATION:30"],
        "bluetooth.connect": ["BLUETOOTH:30", "BLUETOOTH_CONNECT"],
        "camera.capture": [],
        "microphone.record": ["RECORD_AUDIO"],
        "location.foreground": ["ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"],
        "location.background": [
            "ACCESS_COARSE_LOCATION",
            "ACCESS_FINE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        ],
        "notifications.local": ["POST_NOTIFICATIONS"],
        "notifications.push": ["POST_NOTIFICATIONS"],
        "photos.read": ["READ_MEDIA_IMAGES", "READ_EXTERNAL_STORAGE:32"],
        "photos.write": ["WRITE_EXTERNAL_STORAGE:28"],
        "background.execution": ["WAKE_LOCK", "FOREGROUND_SERVICE"],
        "biometrics.authenticate": ["USE_BIOMETRIC"],
        "files.open": [],
        "files.save": [],
        "deep_links.custom_scheme": [],
    }
    capabilities = {item["key"] for item in config.get("appProfile", {}).get("deviceCapabilities", [])}
    entries = {item for key in capabilities for item in permissions[key]}
    manifest = xml.Element("manifest", {"xmlns:android": "http://schemas.android.com/apk/res/android"})
    for item in sorted(entries):
        name, _, limit = item.partition(":")
        if limit and name in entries:
            continue
        element = xml.SubElement(manifest, "uses-permission", {"android:name": "android.permission." + name})
        if limit:
            element.set("android:maxSdkVersion", limit)
        if name == "BLUETOOTH_SCAN":
            element.set("android:usesPermissionFlags", "neverForLocation")
    if "deep_links.custom_scheme" in capabilities:
        activity = xml.SubElement(
            xml.SubElement(manifest, "application"), "activity", {"android:name": ".MainActivity"}
        )
        intent = xml.SubElement(activity, "intent-filter")
        for tag, value in [("action", "VIEW"), ("category", "DEFAULT"), ("category", "BROWSABLE")]:
            xml.SubElement(intent, tag, {"android:name": f"android.intent.{tag}.{value}"})
        xml.SubElement(intent, "data", {"android:scheme": identifier(config).replace("_", "-")})
    path = app / "android/app/src/release/AndroidManifest.xml"
    path.parent.mkdir(parents=True, exist_ok=True)
    xml.ElementTree(manifest).write(path)


def ensure_ndk(app, flutter):
    for gradle in (app / "android/app").glob("build.gradle*"):
        text = re.sub("//.*", "", gradle.read_text())
        if "flutter.ndkVersion" in text:
            extension = (
                flutter.resolve().parents[1]
                / "packages/flutter_tools/gradle/src/main/kotlin/FlutterExtension.kt"
            )
            text = extension.read_text()
        match = re.search(r"""(?:setNdkVersion|ndkVersion)[^\n"']*["']([0-9.]+(?:-[\w.-]+)?)["']""", text)
        if match:
            sdk = Path(os.getenv("ANDROID_HOME") or os.environ["ANDROID_SDK_ROOT"])
            version = match[1]
            if not (sdk / "ndk" / version / "source.properties").exists():
                run(sdk / "cmdline-tools/latest/bin/sdkmanager", f"ndk;{version}", data=b"y\n" * 5)
            return


def flutter_build(config, commit, version, dest):
    workspace = source() / "waterfowl"
    tools = workspace / "tools/swan_build/bin"
    app = workspace / "apps/swan"
    frozen = config["frozenInputs"]
    flutter = Path(shutil.which("flutter"))
    require(parse(run(flutter, "--version", "--machine"))["frameworkVersion"] == version, "Flutter mismatch")
    if not (config.get("sourceRef") or frozen.get("sourceRef")):
        catalog = parse(
            run("dart", "run", tools / "export_catalog.dart", "--repo", source(), "--revision", commit)
        )["catalog"]
        require(
            catalog == config["assembly"]["catalog"]
            and catalog["lockfileDigest"] == "sha256:" + checksum(workspace / "pubspec.lock"),
            "source catalog mismatch",
        )
    native = state() / "native-config.json"
    write(native, config)
    run(
        "dart",
        "run",
        tools / "assemble.dart",
        "--spec",
        native,
        "--checkout",
        source(),
        "--flutter-executable",
        flutter,
    )
    run(flutter, "pub", "get", "--enforce-lockfile", cwd=workspace)
    defines = dict(config["dartDefines"])
    swan = read(state() / "swan-config.json")
    if swan:
        defines["SWAN_CONFIG_JSON"] = canonical(swan)
    path = state() / "defines.json"
    write(path, defines)
    args = [
        "--release",
        "--no-pub",
        f"--build-name={frozen['versionName']}",
        f"--build-number={frozen['buildNumber']}",
        f"--dart-define-from-file={path}",
    ]
    if config["platform"] == "ios":
        ios.configure(app, config)
        identity = state() / "identity.xcconfig"
        identity.write_text(f"SWAN_IOS_BUNDLE_ID = {identifier(config)}\n")
        run(
            flutter,
            "build",
            "ios",
            "--no-codesign",
            *args,
            cwd=app,
            env={"XCODE_XCCONFIG_FILE": str(identity)},
        )
        ios.package(app / "build/ios/iphoneos", dest / "swan-release.ipa", config)
        return
    android_manifest(app, config)
    ensure_ndk(app, flutter)
    env = dict(
        SWAN_ANDROID_APPLICATION_ID=identifier(config),
        SWAN_APP_DISPLAY_NAME=config["appDisplayName"],
        SWAN_ARTIFACT_KIND="unsigned_release",
    )
    for target in config["targets"]:
        kind, relative = (
            ("apk", "flutter-apk/app-release.apk")
            if target == "apk"
            else ("appbundle", "bundle/release/app-release.aab")
        )
        run(flutter, "build", kind, *args, cwd=app, env=env)
        shutil.copyfile(app / "build/app/outputs" / relative, dest / f"swan-release.{target}")


def native_build(config, commit, version, dest):
    workspace = source() / "waterfowl"
    rust = read(workspace / "toolchain.lock.json")["rust"]["version"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", rust), "invalid Rust version")
    run("rustup", "toolchain", "install", rust, "--profile", "minimal")
    os.environ.update(RUSTUP_TOOLCHAIN=rust, CARGO_BUILD_JOBS="2")
    for directory in (workspace, workspace / "apps/swan/native/ios/embed-runtime"):
        run("cargo", "fetch", "--locked", cwd=directory)
    swan = ["cargo", "run", "--locked", "-q", "-p", "swan_build", "--"]
    assembly = config["assembly"]
    envelope = state() / "catalog.json"
    write(envelope, dict(catalog=assembly["catalog"], digest=assembly["catalogDigest"]))
    run(
        *swan,
        "verify-source-catalog",
        "--repo",
        source(),
        "--revision",
        commit,
        "--catalog",
        envelope,
        cwd=workspace,
    )
    prefix = temp() / "nsh-toolchain"
    run("just", "install-nsh", prefix, cwd=workspace)
    nsh = prefix / "bin/nsh"
    require(run(nsh, "--version").split()[1].strip("()") == version, "NSH mismatch")
    args = ["--spec", state() / "spec.json", "--checkout", source()]
    run(*swan, "verify-compile-stage", *args, cwd=workspace)
    for target in config["targets"]:
        staging = state() / "nsh-staging" / target
        staging.mkdir(parents=True)
        with TemporaryDirectory() as parent:
            run(
                *swan,
                "compile-release",
                *args,
                "--assembly-parent",
                parent,
                "--staging",
                staging,
                "--target",
                target,
                "--nsh-bin",
                nsh,
                cwd=workspace,
            )
        shutil.copyfile(staging / "unsigned" / f"swan-unsigned.{target}", dest / f"swan-release.{target}")


def build(platform):
    require(
        not {
            "HAWK_STAGE_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "SOURCE_REPO_TOKEN",
            "BUILDBOX_SOURCE_TOKEN",
        }
        & os.environ.keys(),
        "compile cannot carry credentials",
    )
    spec = read(state() / "spec.json")
    config = validate(spec, run_id())
    require(config["platform"] == platform, "wrong build platform")
    commit = run("git", "rev-parse", "HEAD", cwd=source())
    pinned = config.get("commitSha") or ""
    require(
        commit == spec["sourceCommit"]
        and (not re.fullmatch("[a-f0-9]{40}", pinned) or pinned == commit)
        and not run("git", "status", "--porcelain", cwd=source()),
        "modified checkout",
    )
    if platform == "ios":
        expected = config["frozenInputs"].get("xcodeBuild")
        require(not expected or run("xcodebuild", "-version").split()[-1] == expected, "Xcode mismatch")
    mirrors(source())
    runtime = toolchain(config)
    dest = state() / "unsigned"
    dest.mkdir()
    compiler = native_build if runtime["runtime"] == "nsh" else flutter_build
    compiler(config, commit, runtime["toolchain_version"], dest)
    write(
        state() / "unsigned-manifest.json",
        [describe(dest / f"swan-release.{target}", target) for target in config["targets"]],
    )
