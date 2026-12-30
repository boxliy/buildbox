import base64
import hashlib
import os
import plistlib
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from .core import require, run
from .hawk import Hawk
from .spec import SHA


def decode(encoded):
    require(len(encoded) <= 2796204, "resource_limit")
    data = base64.b64decode(encoded, validate=True)
    require(0 < len(data) <= 2 * 1024**2, "resource_limit")
    return data


def password(value):
    require(0 < len(value.encode()) <= 256 and "\x00" not in value, "invalid_material")
    return value


def android_env(material):
    return dict(
        STORE_PASSWORD=password(material["password"]),
        KEY_PASSWORD=password(material.get("keyPassword") or material["password"]),
    )


def instant(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def validity(start, end):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    require(start <= now, "not_yet_valid")
    require(end > now, "expired")


def certificate(der, *, check_validity=True):
    text = run(
        "openssl",
        "x509",
        "-inform",
        "DER",
        "-noout",
        "-dates",
        "-subject",
        "-nameopt",
        "RFC2253",
        "-text",
        data=der,
    )
    dates = [
        datetime.strptime(value.strip(), "%b %d %H:%M:%S %Y GMT")
        for value in re.findall(r"not(?:Before|After)=(.+)", text)
    ]
    if check_validity:
        validity(*dates)
    team = re.search(r"\bOU=([A-Z0-9]{10})\b", text)
    algorithm = re.search(r"Public Key Algorithm:\s*(\S+)", text)[1]
    require(algorithm in ("rsaEncryption", "id-ecPublicKey"), "unsupported_algorithm")
    return dict(
        teamId=team[1] if team else None,
        certificateSha256=hashlib.sha256(der).hexdigest(),
        notBefore=instant(dates[0]),
        expiresAt=instant(dates[1]),
        algorithm="RSA" if algorithm == "rsaEncryption" else "EC",
    )


def validate_android(path, material, expected):
    env = android_env(material)
    args = ["-keystore", path, "-storepass:env", "STORE_PASSWORD"]
    try:
        listing = run("keytool", "-J-Duser.language=en", "-list", "-v", *args, env=env)
    except RuntimeError as error:
        raise ValueError("wrong_password") from error
    aliases = [
        block.splitlines()[0].strip()
        for block in listing.split("Alias name: ")[1:]
        if "Entry type: PrivateKeyEntry" in block
    ]
    selected = expected.get("alias") or (aliases[0] if len(aliases) == 1 else None)
    require(
        selected in aliases
        and 0 < len(aliases) <= 64
        and all(re.fullmatch(r"[^/\\\x00-\x1f]{1,128}", name) for name in aliases),
        "invalid_material",
    )
    entries = []
    for name in aliases:
        der = run("keytool", "-exportcert", *args, "-alias", name, env=env, binary=True)
        info = certificate(der, check_validity=name == selected)
        info.pop("teamId")
        entries.append(dict(alias=name, signingCapable=name == selected, purpose="signing", **info))
        if name == selected:
            expires_at = info["expiresAt"]
            public = run("openssl", "x509", "-inform", "DER", "-pubkey", "-noout", data=der)
    csr = run(
        "keytool", "-certreq", *args, "-alias", selected, "-keypass:env", "KEY_PASSWORD", env=env, binary=True
    )
    run("openssl", "req", "-verify", "-noout", data=csr)
    proof = run("openssl", "req", "-pubkey", "-noout", data=csr)
    require(proof == public, "private_key_mismatch")
    return dict(aliases=entries, expiresAt=expires_at)


def read_pkcs12(path, material, *options):
    env = dict(P12_PASSWORD=password(material["password"]))
    args = ["openssl", "pkcs12", "-in", path, "-passin", "env:P12_PASSWORD"]
    try:
        return run(*args, *options, env=env, binary=True)
    except RuntimeError:
        return run(*args, "-legacy", *options, env=env, binary=True)


def apple_identity(path, material):
    try:
        pem = read_pkcs12(path, material, "-clcerts", "-nokeys")
        key = read_pkcs12(path, material, "-nocerts", "-nodes")
    except RuntimeError as error:
        raise ValueError("wrong_password") from error
    der = run("openssl", "x509", "-outform", "DER", data=pem, binary=True)
    require(
        run("openssl", "pkey", "-pubout", data=key) == run("openssl", "x509", "-noout", "-pubkey", data=pem),
        "private_key_mismatch",
    )
    return der


def profile_data(path):
    require(path.stat().st_size <= 256 * 1024, "resource_limit")
    profile = plistlib.loads(run("security", "cms", "-D", "-i", path, binary=True))
    validity(profile["CreationDate"], profile["ExpirationDate"])
    permissions = profile["Entitlements"]
    devices = profile.get("ProvisionedDevices")
    enterprise = profile.get("ProvisionsAllDevices", False)
    debug = permissions.get("get-task-allow", False)
    require(
        type(enterprise) is bool
        and type(debug) is bool
        and (devices is None or isinstance(devices, list) and 0 < len(devices) <= 200 and not enterprise)
        and (devices or not debug),
        "invalid_material",
    )
    if devices:
        method = "development" if debug else "ad-hoc"
    else:
        method = "enterprise" if enterprise else "app-store"
    (team,) = profile["TeamIdentifier"]
    require(re.fullmatch("[A-Z0-9]{10}", team), "scope_mismatch")
    app = permissions["application-identifier"]
    require(
        app.startswith(team + ".")
        and "*" not in app
        and permissions["com.apple.developer.team-identifier"] == team,
        "scope_mismatch",
    )
    certs = profile["DeveloperCertificates"]
    require(1 <= len(certs) <= 8, "invalid_material")
    public = {
        key: value
        for key, value in permissions.items()
        if len(key) <= 128
        and (isinstance(value, (bool, int)) or isinstance(value, str) and len(value) <= 256)
    }
    return dict(
        uuid=profile["UUID"],
        teamId=team,
        applicationIdentifier=app,
        distributionMethod=method,
        certificateSha256s=[hashlib.sha256(cert).hexdigest() for cert in certs],
        entitlements=public,
        expiresAt=instant(profile["ExpirationDate"]),
    )


def validate_profile(path, expected):
    info = profile_data(path)
    permissions = info["entitlements"]
    for key, actual in [
        ("teamId", info["teamId"]),
        ("bundleId", info["applicationIdentifier"].split(".", 1)[1]),
        ("distribution", info["distributionMethod"].replace("-", "_")),
    ]:
        require(expected.get(key) in (None, actual), "scope_mismatch")
    require(
        not expected.get("certificateSha256") or expected["certificateSha256"] in info["certificateSha256s"],
        "scope_mismatch",
    )
    require(
        all(permissions.get(key) == value for key, value in (expected.get("entitlements") or {}).items()),
        "entitlement_mismatch",
    )
    require(
        not expected.get("requireGetTaskAllow") or permissions.get("get-task-allow"), "entitlement_mismatch"
    )
    require(
        not expected.get("forbidGetTaskAllow") or not permissions.get("get-task-allow"),
        "entitlement_mismatch",
    )
    return info


def inspect_material(kind, material, expected, path):
    path.write_bytes(decode(material["containerBase64"]))
    if kind == "android_keystore":
        return validate_android(path, material, expected)
    if kind == "apple_profile":
        return validate_profile(path, expected)
    require(kind == "apple_certificate", "unsupported_format")
    der = apple_identity(path, material)
    info = certificate(der)
    require(info["teamId"], "scope_mismatch")
    cert = path.with_suffix(".cer")
    cert.write_bytes(der)
    run("security", "verify-cert", "-p", "codeSign", "-c", cert)
    info.pop("algorithm")
    return info


def validate_material():
    client = Hawk(os.environ["VALIDATION_ID"], "validation")
    envelope = client.call("material")
    scope = {
        key: envelope[key]
        for key in ("validationId", "tenantId", "assetId", "versionId", "kind", "toolchainSha")
    }
    require(
        envelope["schemaVersion"] == 1
        and scope["validationId"] == client.identity
        and re.fullmatch(SHA, scope["toolchainSha"])
        and scope["toolchainSha"] == os.environ["VALIDATOR_SHA"],
        "wrong validation scope",
    )
    kind = scope["kind"]
    reasons = []
    metadata = {}
    try:
        with TemporaryDirectory() as private:
            metadata = inspect_material(
                kind, envelope["material"], envelope["expected"], Path(private) / "container"
            )
    except FileNotFoundError:
        reasons.append("tool_unavailable")
    except ValueError as error:
        reasons.append(
            str(error)
            if str(error)
            in {
                "wrong_password",
                "scope_mismatch",
                "resource_limit",
                "expired",
                "not_yet_valid",
                "entitlement_mismatch",
                "unsupported_format",
                "unsupported_algorithm",
                "private_key_mismatch",
            }
            else "invalid_material"
        )
    except Exception:
        reasons.append("validation_failed")
    tools = [
        dict(name=name, version="present")
        for name in ("openssl", "keytool", "security", "codesign")
        if shutil.which(name)
    ]
    evidence = dict(
        privateKeyProven=not reasons and kind != "apple_profile",
        chainTrusted=not reasons and kind != "android_keystore",
        cmsSignatureVerified=not reasons and kind == "apple_profile",
        tools=tools,
        notExecuted=[],
    )
    client.call(
        "result",
        dict(
            scope,
            schemaVersion=1,
            status="invalid" if reasons else "valid",
            reasonCodes=reasons,
            validatedAt=instant(datetime.now(timezone.utc)),
            metadata=metadata,
            evidence=evidence,
        ),
    )
    return 2 if reasons else 0
