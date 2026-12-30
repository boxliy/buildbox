import hashlib
import plistlib
import re
import secrets
import shlex
import shutil
from contextlib import contextmanager
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from .apple_archive import extract_app, swift_support, validate_links
from .core import checksum, require, run
from .material import apple_identity, certificate, decode, profile_data, read_pkcs12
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
                CODE_SIGN_ENTITLEMENTS="",
            )
    path.write_bytes(plistlib.dumps(project))
    podfile = app / "ios/Podfile"
    if podfile.exists():
        text = podfile.read_text()
        hook = re.compile(r"(?m)^([ \t]*)post_install\s+do\s*\|\s*(\w+)\s*\|")
        match = hook.search(text)
        if not match:
            require(not re.search(r"(?m)^\s*post_install\b", text), "unsupported Podfile hook")
            text += "\npost_install do |installer|\nend\n"
            match = hook.search(text)
        indent, installer = match.groups()
        patch = f"""
{indent}  {installer}.pods_project.targets.each do |pod_target|
{indent}    pod_target.build_configurations.each do |config|
{indent}      config.build_settings['CODE_SIGNING_ALLOWED'] = 'NO'
{indent}    end
{indent}  end"""
        if patch not in text:
            podfile.write_text(text[: match.end()] + patch + text[match.end() :])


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


def archive_app(app, dest, support=()):
    validate_links(app)
    with ZipFile(dest, "x", ZIP_DEFLATED) as archive:
        for path in sorted(app.rglob("*")):
            name = "Payload/" + path.relative_to(app.parent).as_posix()
            if path.is_symlink():
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o120777 << 16
                archive.writestr(entry, path.readlink().as_posix())
            elif path.is_file() or not any(path.iterdir()):
                archive.write(path, name)
        for library in support:
            archive.write(library, "SwiftSupport/iphoneos/" + library.name)


def package(directory, dest, config):
    (app,) = directory.glob("*.app")
    validate_links(app)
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
    previous = shlex.split(run("security", "list-keychains", "-d", "user"))
    run("security", "create-keychain", "-p", key, chain)
    try:
        run("security", "list-keychains", "-d", "user", "-s", chain, *previous)
        run("security", "set-keychain-settings", "-lut", "600", chain)
        run("security", "unlock-keychain", "-p", key, chain)
        options = ["-k", chain, "-P", material["password"], "-T", "/usr/bin/codesign"]
        try:
            run("security", "import", container, *options)
        except RuntimeError:
            env = {"P12_PASSWORD": material["password"]}
            legacy = private / "legacy.p12"
            certs = private / "certificates.pem"
            read_pkcs12(container, material, "-nokeys", "-out", certs)
            pem = read_pkcs12(container, material, "-nocerts", "-nodes")
            run(
                "openssl",
                "pkcs12",
                "-export",
                "-legacy",
                "-in",
                certs,
                "-inkey",
                "/dev/stdin",
                "-out",
                legacy,
                "-passout",
                "env:P12_PASSWORD",
                env=env,
                data=pem,
            )
            run("security", "import", legacy, *options)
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
        try:
            run("security", "list-keychains", "-d", "user", "-s", *previous)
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
    app = extract_app(path, private / "extracted")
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
    nested = [
        item for item in app.rglob("*") if not item.is_symlink() and item.suffix in (".framework", ".dylib")
    ]
    support = swift_support(app, private)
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
        archive_app(app, dest, support)
    return dict(components=proofs)
