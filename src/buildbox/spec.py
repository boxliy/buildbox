import base64
import hashlib
import re

from .app_configuration import HASH, validate_app
from .core import digest, require, write

SHA = r"[0-9a-f]{40}"
VERSION = r"[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}"
TARGETS = {"android": ["aab", "apk"], "ios": ["ipa"]}


def identity(config):
    return digest({key: value for key, value in config.items() if key != "artifactPrefix"})


def reject_secrets(value):
    if isinstance(value, dict):
        for key, item in value.items():
            require(
                re.sub("[^a-z0-9]", "", key.lower())
                not in {
                    "token",
                    "secret",
                    "authorization",
                    "credential",
                    "password",
                    "privatekey",
                    "keystore",
                    "wrappeddek",
                    "ciphertext",
                    "payloadciphertext",
                    "uploads",
                    "callbackurl",
                },
                "credential in build inputs",
            )
            reject_secrets(item)
    elif isinstance(value, list):
        for item in value:
            reject_secrets(item)


def packaging(config):
    modes = []
    for key in ("artifactPackaging", "artifactPackagingMode", "packagingMode"):
        if key in config:
            value = config[key]
            modes.append(value["mode"] if isinstance(value, dict) else value)
    require(
        all(mode in ("bundle", "raw") for mode in modes) and len(set(modes)) <= 1, "invalid packaging mode"
    )
    return modes[0] if modes else "bundle"


def identifier(config):
    return (
        config.get("applicationIdentifier") or config.get("androidApplicationId") or config.get("iosBundleId")
    )


def inventory(items, native=False):
    paths = [item["path"] for item in items]
    require(paths == sorted(set(paths)) and (native or len(items) <= 256), "invalid resource inventory")
    for item in items:
        path = item["path"]
        require(
            set(item) == {"path", "sha256"}
            and not {"", ".", ".."}.intersection(path.split("/"))
            and (native or re.fullmatch(r"waterfowl/[A-Za-z0-9/._@-]{1,502}", path))
            and re.fullmatch(
                r"[0-9a-f]{64}", item["sha256"].removeprefix("sha256:") if native else item["sha256"]
            ),
            "invalid resource",
        )


def frozen_inputs(config, ref):
    frozen = config["frozenInputs"]
    require(
        frozen.keys()
        <= {
            "tenantId",
            "appId",
            "platform",
            "sourceRepo",
            "commitSha",
            "sourceRef",
            "flutterVersion",
            "fvmrc",
            "versionName",
            "buildNumber",
            "brandAssets",
            "builtinResources",
            "languages",
            "signingReference",
            "xcodeBuild",
            "iosComponentTargets",
            "nsh",
            "i18nSnapshot",
        },
        "unknown frozen input",
    )
    require(frozen["brandAssets"], "missing brand assets")
    for group in ("brandAssets", "builtinResources", "languages"):
        inventory(frozen.get(group, []))
    if "nsh" in frozen:
        native = frozen["nsh"]
        for group in ("lockfileInventory", "localeFiles"):
            inventory(native[group], native=True)
        for key in ("lockfileDigest", "catalogDigest", "registrationDigest"):
            require(re.fullmatch(HASH, native[key]), "invalid NSH digest")
        workflow = native["workflow"]
        require(
            type(workflow["repositoryId"]) is int
            and workflow["workflow"].endswith(".yml")
            and re.fullmatch(SHA, workflow["approvedSha"]),
            "invalid NSH workflow",
        )
    elif not ref or frozen.get("fvmrc"):
        pin = frozen["fvmrc"]
        require(
            pin["path"] == "waterfowl/.fvmrc"
            and ((ref and pin["sha256"] == "") or re.fullmatch("[0-9a-f]{64}", pin["sha256"])),
            "invalid Flutter pin",
        )
    components = frozen.get("iosComponentTargets", {})
    if config["platform"] == "ios":
        require(
            (ref and not frozen.get("xcodeBuild")) or re.fullmatch("[A-Za-z0-9]{1,32}", frozen["xcodeBuild"]),
            "invalid Xcode build",
        )
        require(
            len(set(components.values())) == len(components) <= 32
            and "Runner" not in components.values()
            and all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) for value in components.values()),
            "invalid iOS targets",
        )
    else:
        require(not components and not frozen.get("xcodeBuild"), "unexpected iOS inputs")
    signing = config.get("signing") or {}
    if signing.get("source") == "tenant":
        require(re.fullmatch("[a-f0-9]{64}", signing["certificateSha256"]), "invalid signing certificate")
        if config["platform"] == "android":
            require(
                (signing["purpose"], signing["distributionMethod"])
                in (("direct", "direct"), ("play_upload", "play")),
                "invalid Android signing",
            )
        else:
            require(
                signing["purpose"] == "apple_distribution"
                and signing["distributionMethod"] in ("development", "ad-hoc", "enterprise", "app-store"),
                "invalid Apple signing",
            )


def validate(spec, expected):
    config = spec["config"]
    frozen = config["frozenInputs"]
    reject_secrets(config)
    require(
        config.keys()
        <= {
            "schemaVersion",
            "tenantId",
            "appId",
            "platform",
            "targets",
            "commitSha",
            "sourceRef",
            "sourceRepo",
            "appProfile",
            "artifactPrefix",
            "frozenInputs",
            "appDisplayName",
            "appName",
            "appSlug",
            "tenantSlug",
            "applicationIdentifier",
            "androidApplicationId",
            "iosBundleId",
            "dartDefines",
            "storageProfileId",
            "storageProfileRevision",
            "signing",
            "packagingRevision",
            "brandResources",
            "assembly",
            "appConfiguration",
            "revisionManifest",
            "swanConfig",
            "artifactPackaging",
            "artifactPackagingMode",
            "packagingMode",
        },
        "unknown config field",
    )
    require(
        not spec.get("uploads")
        and spec["runId"] == expected
        and type(config["schemaVersion"]) is int
        and config["schemaVersion"] in (2, 3, 4)
        and spec["specHash"] == identity(config),
        "invalid BuildSpec identity",
    )
    if config["schemaVersion"] != 2:
        require(
            ("nsh" in frozen) == (config["schemaVersion"] == 4) and "appConfiguration" in config,
            "wrong native schema",
        )
    if "revisionManifest" in config:
        revisions = config["revisionManifest"]
        require(
            set(revisions) == {"featureRevision", "shellRevision", "appearanceRevision", "resourceRevision"}
            and all(
                type(value) is int and value >= (0 if key == "appearanceRevision" else 1)
                for key, value in revisions.items()
            ),
            "invalid revisions",
        )
    for key in ("sourceRepo", "targets", "commitSha", "tenantId", "appId", "platform", "sourceRef"):
        value = config.get(key, frozen.get(key))
        require(spec.get(key, value) == frozen.get(key, value) == value, "inconsistent frozen scope")
    for key in ("tenantId", "appId", "storageProfileId"):
        if key in config:
            require(re.fullmatch("[1-9][0-9]*", config[key]) and int(config[key]) < 2**63, "invalid id")
    prefix = spec["artifactPrefix"]
    require(
        config["artifactPrefix"] and prefix.startswith(config["artifactPrefix"]) and ".." not in prefix,
        "invalid artifact prefix",
    )
    platform = config["platform"]
    targets = config["targets"]
    require(
        targets and targets == sorted(set(targets)) and set(targets) <= set(TARGETS[platform]),
        "invalid targets",
    )
    segment = "[A-Za-z][A-Za-z0-9_-]*" if platform == "ios" else "[A-Za-z][A-Za-z0-9_]*"
    require(
        re.fullmatch(segment + rf"(\.{segment})+", identifier(config)) and config["appDisplayName"].strip(),
        "invalid app identity",
    )
    require(config["dartDefines"]["SWAN_INTERNAL_BUILD"] == "false", "internal build prohibited")
    require(
        type(frozen["buildNumber"]) is int
        and 1 <= frozen["buildNumber"] <= 2100000000
        and re.fullmatch(VERSION, frozen["versionName"])
        and re.fullmatch(r"signing:[A-Za-z0-9:._-]{1,120}", frozen["signingReference"]),
        "invalid version or signing reference",
    )
    ref = config.get("sourceRef") or frozen.get("sourceRef")
    if ref:
        require(
            re.fullmatch("[A-Za-z0-9._][A-Za-z0-9._/-]{0,127}", ref)
            and ".." not in ref
            and not ref.endswith("/"),
            "invalid source ref",
        )
        require(
            frozen.get("commitSha") in (None, "", ref) or re.fullmatch(SHA, frozen["commitSha"]),
            "invalid source commit",
        )
    else:
        require(re.fullmatch(SHA, frozen["commitSha"]), "invalid source commit")
    assembly = config["assembly"]
    frozen_inputs(config, ref)
    catalog = assembly["catalog"]
    require(
        assembly["catalogDigest"] == digest(catalog)
        and assembly["revision"] >= 1
        and re.fullmatch(HASH, catalog["lockfileDigest"])
        and (ref or catalog["sourceCommit"] == frozen["commitSha"]),
        "invalid catalog",
    )
    require(("nsh" in frozen) == (catalog.get("runtime") == "nsh"), "inconsistent toolchain")
    if catalog.get("runtime") == "nsh":
        require(
            catalog["schemaVersion"] == 2
            and frozen["nsh"]["runtime"] == "nsh"
            and not frozen.get("flutterVersion"),
            "invalid NSH inputs",
        )
    else:
        require(
            catalog["schemaVersion"] == 1
            and catalog["flutterVersion"] == frozen["flutterVersion"]
            and re.fullmatch(VERSION, frozen["flutterVersion"]),
            "invalid Flutter inputs",
        )
    selected = set()
    require(1 <= len(assembly["selections"]) <= 256, "invalid selections")
    for selection in assembly["selections"]:
        matches = [
            item
            for item in catalog["presentations"]
            if item["feature"] == selection["feature"] and item["presentation"] == selection["presentation"]
        ]
        require(
            len(matches) == 1
            and platform in matches[0]["platforms"]
            and selection["feature"] not in selected,
            "invalid selection",
        )
        selected.add(selection["feature"])
    if "appConfiguration" in config:
        validate_app(config)
    else:
        require("HOME" in selected, "missing HOME")
    for item in config.get("brandResources", []):
        data = base64.b64decode(item["contentBase64"], validate=True)
        require(
            0 < len(data) <= 8388608
            and hashlib.sha256(data).hexdigest() == item["sha256"]
            and item["path"] in ("waterfowl/.aviary-brand/icon.png", "waterfowl/.aviary-brand/launch.png"),
            "invalid brand asset",
        )
    packaging(config)
    return config


def export(spec, commit, compile_dir, sign_dir):
    config = spec["config"]
    shared = dict(
        runId=spec["runId"],
        specHash=spec["specHash"],
        sourceCommit=commit,
        targets=config["targets"],
        artifactPrefix=spec["artifactPrefix"],
    )
    write(
        compile_dir / "spec.json",
        dict(
            shared,
            config=config,
            sourceRepo=config["sourceRepo"],
            commitSha=config.get("commitSha"),
            buildSpecId=spec["id"],
            dartDefines=config["dartDefines"],
        ),
    )
    write(compile_dir / "app-configuration.json", config.get("appConfiguration", {}))
    write(compile_dir / "dart-defines.json", config["dartDefines"])
    write(compile_dir / "swan-config.json", config.get("appConfiguration", config.get("swanConfig", {})))
    frozen = config["frozenInputs"]
    write(
        sign_dir / "sign.json",
        dict(
            shared,
            platform=config["platform"],
            packagingMode=packaging(config),
            applicationIdentifier=identifier(config),
            versionName=frozen["versionName"],
            buildNumber=frozen["buildNumber"],
        ),
    )
