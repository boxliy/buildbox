import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as xml
from zipfile import ZipFile

from . import ios
from .apple_archive import link_target
from .artifacts import describe
from .core import checksum, read, require, run, run_id, state, write
from .hawk import Hawk
from .material import android_env, decode
from .spec import TARGETS


def check_unsigned(path):
    require(not path.is_symlink() and 0 < path.stat().st_size <= 512 * 1024**2, "invalid unsigned file")
    with ZipFile(path) as archive:
        entries = archive.infolist()
        require(
            0 < len(entries) <= 100000 and sum(item.file_size for item in entries) <= 1024**3,
            "unsafe archive size",
        )
        names = set()
        for item in entries:
            name = item.filename.removesuffix("/")
            parts = name.split("/")
            require(
                name.casefold() not in names
                and not {"", ".", "..", "_CodeSignature", "embedded.mobileprovision"}.intersection(parts)
                and "\\" not in name
                and not item.flag_bits & 1
                and (
                    (item.external_attr >> 16) & 0xF000 in (0, 0x8000, 0x4000)
                    or (
                        path.suffix == ".ipa"
                        and (item.external_attr >> 16) & 0xF000 == 0xA000
                        and 0 < item.file_size <= 4096
                        and not item.is_dir()
                    )
                )
                and not re.match(r"META-INF/.*\.(SF|RSA|DSA|EC)$", name.upper()),
                "unsafe or signed archive",
            )
            names.add(name.casefold())
            if (item.external_attr >> 16) & 0xF000 == 0xA000:
                require(parts[0] == "Payload" and parts[1].endswith(".app"), "unexpected IPA link")
                link_target(Path(*parts[2:]), Path(archive.read(item).decode()))
        require(archive.testzip() is None, "invalid archive checksum")
    if path.suffix != ".apk":
        return
    with path.open("rb") as stream:
        previous = b""
        for block in iter(lambda: stream.read(1024**2), b""):
            require(b"APK Sig Block 42" not in previous + block, "already signed APK")
            previous = block[-16:]


def android_identity(path, metadata):
    if path.suffix == ".apk":
        result = run("aapt2", "dump", "badging", path)
        match = re.search(r"package: name='([^']+)' versionCode='([^']+)' versionName='([^']+)'", result)
        require(match, "missing APK identity")
        actual = match.groups()
    else:
        jar = Path(os.environ["BUILDBOX_BUNDLETOOL_JAR"])
        require(
            checksum(jar) == "378b5434cd1378bef6b2bc527b8c7f0ff2584b273830335bce54d6d0813c8584",
            "invalid bundletool",
        )
        manifest = xml.fromstring(
            run("java", "-jar", jar, "dump", "manifest", f"--bundle={path}", "--module=base")
        )
        android = "{http://schemas.android.com/apk/res/android}"
        actual = (
            manifest.get("package"),
            manifest.get(android + "versionCode"),
            manifest.get(android + "versionName"),
        )
    require(
        actual == (metadata["applicationIdentifier"], str(metadata["buildNumber"]), metadata["versionName"]),
        "wrong Android identity",
    )


def sign_android(path, dest, metadata, material, private):
    android_identity(path, metadata)
    store = private / "keystore"
    store.write_bytes(decode(material["containerBase64"]))
    env = android_env(material)
    alias = material["alias"]
    args = ["-keystore", store, "-storepass:env", "STORE_PASSWORD"]
    cert = run("keytool", "-exportcert", *args, "-alias", alias, env=env, binary=True)
    run("openssl", "x509", "-inform", "DER", "-checkend", "0", "-noout", data=cert)
    if path.suffix == ".apk":
        aligned = private / "aligned.apk"
        run("zipalign", "-p", "-f", "4", path, aligned)
        run(
            "apksigner",
            "sign",
            "--ks",
            store,
            "--ks-key-alias",
            alias,
            "--ks-pass",
            "env:STORE_PASSWORD",
            "--key-pass",
            "env:KEY_PASSWORD",
            "--out",
            dest,
            aligned,
            env=env,
        )
        run("zipalign", "-c", "-p", "4", dest)
        output = run("apksigner", "verify", "--verbose", "--print-certs", dest)
        fingerprints = re.findall(r"Signer #\d+ certificate SHA-256 digest: ([a-fA-F0-9]+)", output)
    else:
        text = run("openssl", "x509", "-inform", "DER", "-text", "-noout", data=cert)
        algorithm = {"rsaEncryption": "SHA256withRSA", "id-ecPublicKey": "SHA256withECDSA"}[
            re.search(r"Public Key Algorithm:\s*(\S+)", text)[1]
        ]
        run(
            "jarsigner",
            *args,
            "-keypass:env",
            "KEY_PASSWORD",
            "-sigalg",
            algorithm,
            "-digestalg",
            "SHA-256",
            "-signedjar",
            dest,
            path,
            alias,
            env=env,
        )
        run("jarsigner", "-verify", "-strict", *args, dest, env=env)
        output = run("keytool", "-J-Duser.language=en", "-printcert", "-jarfile", dest)
        fingerprints = re.findall(r"SHA256:\s*([0-9A-Fa-f:]+)", output)
    require(
        [value.replace(":", "").lower() for value in fingerprints] == [metadata["certificateSha256"]],
        "wrong signer",
    )
    android_identity(dest, metadata)
    return {}


def sign(platform):
    root = state()
    context = read(root / "sign.json")
    require(
        context["runId"] == run_id()
        and platform == context["platform"]
        and context["targets"]
        and sorted(set(context["targets"])) == context["targets"]
        and set(context["targets"]) <= set(TARGETS[platform]),
        "invalid sign inputs",
    )
    unsigned = read(root / "unsigned-manifest.json")
    paths = [root / "unsigned" / f"swan-release.{target}" for target in context["targets"]]
    require(unsigned == [describe(path, path.suffix[1:]) for path in paths], "unsigned package mismatch")
    for path in paths:
        check_unsigned(path)
    client = Hawk(run_id(), "sign")
    response = client.call("signing-material")
    metadata = response["metadata"]
    for key in (
        "platform",
        "runId",
        "specHash",
        "targets",
        "applicationIdentifier",
        "buildNumber",
        "versionName",
    ):
        require(metadata[key] == context[key], "wrong signing scope")
    dest = root / "artifacts"
    dest.mkdir()
    artifacts = []
    signer = sign_android if platform == "android" else ios.sign
    for path in paths:
        target = path.suffix[1:]
        signed = dest / path.name
        with TemporaryDirectory() as private:
            extra = signer(path, signed, metadata, response["material"], Path(private))
        info = describe(signed, target)
        client.call(
            "signing-proofs",
            dict(
                target=target,
                signingVersionId=metadata["versionId"],
                certificateSha256=metadata["certificateSha256"],
                byteSize=info["byteSize"],
                sha256=info["sha256"].removeprefix("sha256:"),
                **extra,
            ),
        )
        artifacts.append(dict(info, certificateSha256=metadata["certificateSha256"], signMode="signed"))
    write(
        root / "sign-proof.json",
        dict(
            runId=run_id(),
            specHash=context["specHash"],
            signer=platform,
            signingVersionId=metadata["versionId"],
            artifacts=artifacts,
        ),
    )
