import hashlib
import plistlib
import re
import secrets
import shutil
from contextlib import contextmanager
from zipfile import ZIP_DEFLATED, ZipFile

from .core import checksum, require, run
from .material import apple_identity, certificate, decode, profile_data
from .spec import identifier

USAGE = {
    "camera.capture": "NSCameraUsageDescription",
    "microphone.record": "NSMicrophoneUsageDescription",
    "location.foreground": "NSLocationWhenInUseUsageDescription",
    "location.background": "NSLocationAlwaysAndWhenInUseUsageDescription",
    "photos.read": "NSPhotoLibraryUsageDescription",
    "photos.write": "NSPhotoLibraryAddUsageDescription",
    "biometrics.authenticate": "NSFaceIDUsageDescription",
    "bluetooth.scan": "NSBluetoothAlwaysUsageDescription",
    "bluetooth.connect": "NSBluetoothAlwaysUsageDescription",
}
MODES = {
    "location.background": "location",
    "notifications.push": "remote-notification",
    "background.execution": "fetch",
}


def configure(app, config):
    path = app / "ios/Runner.xcodeproj/project.pbxproj"
    project = plistlib.loads(run("plutil", "-convert", "xml1", "-o", "-", path, binary=True))
    objects = project["objects"]
    frozen = config["frozenInputs"]
    main = identifier(config)
    targets = {"Runner": main}
    for component in config["signing"].get("components") or []:
        bundle = component["applicationIdentifier"]
        if bundle != main:
            require(bundle.startswith(main + "."), "invalid component")
            name = frozen["iosComponentTargets"][bundle[len(main) + 1 :]]
            require(name not in targets, "duplicate target")
            targets[name] = bundle
    for name, bundle in targets.items():
        (target,) = [
            item for item in objects.values() if item["isa"] == "PBXNativeTarget" and item["name"] == name
        ]
        for ref in objects[target["buildConfigurationList"]]["buildConfigurations"]:
            objects[ref].setdefault("buildSettings", {}).update(
                PRODUCT_BUNDLE_IDENTIFIER=bundle,
                MARKETING_VERSION=frozen["versionName"],
                CURRENT_PROJECT_VERSION=str(frozen["buildNumber"]),
                INFOPLIST_KEY_CFBundleDisplayName=config["appDisplayName"],
                DEVELOPMENT_TEAM=config["signing"]["teamId"],
                CODE_SIGNING_ALLOWED="NO",
                CODE_SIGNING_REQUIRED="NO",
            )
    path.write_bytes(plistlib.dumps(project))


def privacy(metadata, locale):
    result = {}
    for capability in metadata.get("deviceCapabilities") or []:
        key = capability["key"]
        require(key in USAGE or key in MODES, "unsupported capability")
        if key not in USAGE:
            continue
        purposes = {item["locale"]: item["description"] for item in capability.get("purposes") or []}
        text = purposes.get(locale) or purposes.get(metadata.get("defaultLocale"))
        if not text:
            require(metadata.get("source") != "tenant", "missing privacy purpose")
            label = "Bluetooth" if key.startswith("bluetooth.") else key
            text = f"{metadata.get('appDisplayName', 'App')} uses {label} for enabled app features."
        previous = result.get(USAGE[key])
        result[USAGE[key]] = f"{previous} {text}" if previous and previous != text else text
    if USAGE["location.background"] in result:
        result.setdefault(USAGE["location.foreground"], result[USAGE["location.background"]])
    return result


def products(app, metadata):
    components = {item["applicationIdentifier"]: item for item in metadata.get("components") or []}
    components.pop(metadata["applicationIdentifier"], None)
    nested = [path for path in app.rglob("*") if path.suffix in (".app", ".appex")]
    for product in sorted(nested, key=lambda path: len(path.parts), reverse=True) + [app]:
        info = plistlib.loads((product / "Info.plist").read_bytes())
        bundle = info["CFBundleIdentifier"]
        current = metadata
        if product != app:
            require(bundle.startswith(metadata["applicationIdentifier"] + "."), "invalid nested bundle")
            current = {**metadata, "deviceCapabilities": [], **components.pop(bundle)}
        require(
            bundle == current["applicationIdentifier"]
            and info["CFBundleShortVersionString"] == current["versionName"]
            and str(info["CFBundleVersion"]) == str(current["buildNumber"])
            and info["CFBundleSupportedPlatforms"] == ["iPhoneOS"]
            and re.fullmatch(r"[A-Za-z0-9_.-]+", info["CFBundleExecutable"])
            and (product / info["CFBundleExecutable"]).is_file(),
            "invalid iOS product",
        )
        yield product, current, info
    require(not components, "missing component")


def project_privacy(product, metadata, info, verify=False):
    expected = privacy(metadata, metadata.get("defaultLocale"))
    managed = set(USAGE.values()) | {
        "NSBluetoothPeripheralUsageDescription",
        "NSLocationAlwaysUsageDescription",
    }
    capabilities = {item["key"] for item in metadata.get("deviceCapabilities") or []}
    modes = [value for key, value in MODES.items() if key in capabilities]
    if verify:
        require(
            {key: info[key] for key in managed & info.keys()} == expected
            and info.get("UIBackgroundModes", []) == modes
            and (
                not metadata.get("appDisplayName")
                or info["CFBundleDisplayName"] == metadata["appDisplayName"]
            ),
            "privacy mismatch",
        )
    else:
        for key in managed | {"UIBackgroundModes"}:
            info.pop(key, None)
        info.update(expected, CFBundleDisplayName=metadata["appDisplayName"])
        if modes:
            info["UIBackgroundModes"] = modes
        (product / "Info.plist").write_bytes(plistlib.dumps(info))
    localized = {item["locale"]: item for item in metadata.get("localizations") or []}
    for path in product.glob("*.lproj/InfoPlist.strings"):
        if path.parent.stem not in localized:
            content = plistlib.loads(run("plutil", "-convert", "xml1", "-o", "-", path, binary=True))
            if verify:
                require(not managed.intersection(content), "unexpected privacy override")
            else:
                path.write_bytes(
                    plistlib.dumps({key: value for key, value in content.items() if key not in managed})
                )
    for locale, item in localized.items():
        require(re.fullmatch("[A-Za-z0-9-]+", locale), "invalid locale")
        path = product / f"{locale}.lproj/InfoPlist.strings"
        content = dict(privacy(metadata, locale), CFBundleDisplayName=item["displayName"])
        if verify:
            require(plistlib.loads(path.read_bytes()) == content, "invalid localized privacy")
        else:
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(plistlib.dumps(content))


def archive_app(app, dest):
    with ZipFile(dest, "x", ZIP_DEFLATED) as archive:
        for path in sorted(app.rglob("*")):
            require(not path.is_symlink(), "unsafe iOS link")
            if path.is_file():
                archive.write(path, "Payload/" + path.relative_to(app.parent).as_posix())


def package(directory, dest, config):
    (app,) = directory.glob("*.app")
    metadata = dict(
        config["appProfile"],
        applicationIdentifier=identifier(config),
        appDisplayName=config["appDisplayName"],
        versionName=config["frozenInputs"]["versionName"],
        buildNumber=config["frozenInputs"]["buildNumber"],
        source=config["signing"]["source"],
        components=config["signing"].get("components"),
    )
    for product, current, info in products(app, metadata):
        project_privacy(product, current, info)
    for path in list(app.rglob("_CodeSignature")):
        shutil.rmtree(path)
    for path in app.rglob("embedded.mobileprovision"):
        path.unlink()
    archive_app(app, dest)


@contextmanager
def keychain(private, container, material, der):
    key = secrets.token_hex(32)
    chain = private / "build.keychain-db"
    run("security", "create-keychain", "-p", key, chain)
    try:
        run("security", "unlock-keychain", "-p", key, chain)
        run(
            "security",
            "import",
            container,
            "-k",
            chain,
            "-P",
            material["password"],
            "-T",
            "/usr/bin/codesign",
        )
        run(
            "security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", key, chain
        )
        yield [
            "codesign",
            "--force",
            "--sign",
            hashlib.sha1(der).hexdigest(),
            "--keychain",
            chain,
            "--timestamp=none",
        ]
    finally:
        run("security", "delete-keychain", chain)


def entitlements(profile, metadata):
    method = metadata["distributionMethod"]
    team = metadata["teamId"]
    require(
        profile["teamId"] == team
        and profile["distributionMethod"] == method
        and metadata["certificateSha256"] in profile["certificateSha256s"]
        and (not metadata.get("profileUuid") or profile["uuid"] == metadata["profileUuid"]),
        "wrong provisioning profile",
    )
    requested = {
        "application-identifier": f"{team}.{metadata['applicationIdentifier']}",
        "com.apple.developer.team-identifier": team,
        "get-task-allow": method == "development",
    }
    if any(item["key"] == "notifications.push" for item in metadata.get("deviceCapabilities") or []):
        requested["aps-environment"] = "development" if method == "development" else "production"
    require(
        all(profile["entitlements"].get(key) == value for key, value in requested.items()),
        "missing entitlement",
    )
    return requested


def sign(path, dest, metadata, material, private):
    tree = private / "extracted"
    with ZipFile(path) as archive:
        for item in archive.infolist():
            require(item.filename.startswith("Payload/"), "unexpected IPA entry")
            extracted = tree / item.filename
            archive.extract(item, tree)
            if item.external_attr >> 16 & 0o111:
                extracted.chmod(0o755)
    (app,) = (tree / "Payload").glob("*.app")
    container = private / "identity.p12"
    container.write_bytes(decode(material["containerBase64"]))
    der = apple_identity(container, material)
    require(certificate(der)["certificateSha256"] == metadata["certificateSha256"], "certificate mismatch")
    profiles = {
        item["applicationIdentifier"]: item["provisioningProfileBase64"]
        for item in material.get("components") or []
    }
    profiles[metadata["applicationIdentifier"]] = material["provisioningProfileBase64"]
    proofs = []
    nested = [item for item in app.rglob("*") if item.suffix in (".framework", ".dylib")]
    with keychain(private, container, material, der) as command:
        for item in sorted(nested, key=lambda path: len(path.parts), reverse=True):
            run(*command, item)
        for product, current, info in products(app, metadata):
            project_privacy(product, current, info, verify=True)
            embedded = product / "embedded.mobileprovision"
            data = decode(profiles[current["applicationIdentifier"]])
            embedded.write_bytes(data)
            require(
                not current.get("profileSha256") or checksum(embedded) == current["profileSha256"],
                "wrong profile hash",
            )
            requested = entitlements(profile_data(embedded), current)
            plist = private / "entitlements.plist"
            plist.write_bytes(plistlib.dumps(requested))
            run(*command, "--entitlements", plist, product)
            actual = run("codesign", "--display", "--entitlements", ":-", product, binary=True)
            require(
                plistlib.loads(actual) == requested and embedded.read_bytes() == data,
                "wrong signed entitlements",
            )
            nested.append(product)
            proofs.append(
                dict(
                    applicationIdentifier=current["applicationIdentifier"],
                    profileUuid=current.get("profileUuid"),
                    profileVersionId=current.get("profileVersionId"),
                    entitlements=requested,
                )
            )
        for index, product in enumerate(nested):
            prefix = private / f"cert-{index}-"
            run("codesign", "--verify", "--strict", product)
            run("codesign", "--display", "--extract-certificates", prefix, product)
            require((private / f"cert-{index}-0").read_bytes() == der, "wrong code signer")
        run("codesign", "--verify", "--deep", "--strict", app)
        archive_app(app, dest)
    return dict(components=proofs)
