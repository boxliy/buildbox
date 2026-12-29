import os
import re
from contextlib import suppress
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.request import Request, build_opener
from zipfile import ZipFile

from .core import canonical, checksum, read, require, run_id, state
from .hawk import Hawk, NoRedirect
from .spec import SHA, TARGETS

MIB = 1024 * 1024
MULTIPART = "artifact-uploads/multipart/"


def describe(path, target):
    require(
        path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 512 * MIB, "invalid artifact"
    )
    mime = "application/vnd.android.package-archive" if target == "apk" else "application/octet-stream"
    return dict(
        target=target,
        fileName=path.name,
        byteSize=path.stat().st_size,
        sha256="sha256:" + checksum(path),
        contentType="application/zip" if path.suffix == ".zip" else mime,
    )


def package(path, context, proof):
    target = proof["target"]
    raw = describe(path, target)
    require(
        raw["sha256"] == proof["sha256"] and raw["byteSize"] == proof["byteSize"], "signed artifact changed"
    )
    if context["packagingMode"] == "raw":
        return path, raw
    require(
        context["packagingMode"] == "bundle"
        and re.fullmatch(SHA, context["sourceCommit"])
        and re.fullmatch("[a-f0-9]{64}", proof["certificateSha256"]),
        "invalid bundle metadata",
    )
    payload = dict(
        raw,
        path=path.name,
        sha256=raw["sha256"].removeprefix("sha256:"),
        signing={"certSha256": proof["certificateSha256"]},
    )
    manifest = dict(
        schemaVersion=1,
        platform=context["platform"],
        packageName=context["applicationIdentifier"],
        versionName=context["versionName"],
        buildNumber=str(context["buildNumber"]),
        buildRunId=context["runId"],
        sourceCommit=context["sourceCommit"],
        createdAt=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        artifacts=[payload],
    )
    bundle = path.with_suffix(path.suffix + ".zip")
    with ZipFile(bundle, "x") as archive:
        archive.writestr("manifest.yml", canonical(manifest) + "\n")
        archive.write(path, path.name)
    return bundle, describe(bundle, target)


def put(grant, data, size):
    url = grant["url"]
    require(url.startswith("https://"), "OSS requires HTTPS")
    headers = {key: value for key, value in grant.get("headers", {}).items() if key.lower() != "expect"}
    headers["Content-Length"] = str(size)
    with build_opener(NoRedirect).open(Request(url, data, headers, method="PUT"), timeout=300) as response:
        return response.headers.get("ETag")


def grants(response):
    parts = {part["partNumber"]: part for part in response["parts"]}
    require(len(parts) == len(response["parts"]), "duplicate part grant")
    return parts


def multipart(client, stream, body):
    size = int(os.getenv("BUILDBOX_MULTIPART_PART_SIZE_BYTES", 16 * MIB))
    require(8 * MIB <= size <= 16 * MIB, "invalid part size")
    response = client.call(MULTIPART + "init", dict(body, partSize=size))
    scope = dict(target=body["target"], uploadId=response["uploadId"], contentType=body["contentType"])
    require(scope["uploadId"], "missing upload id")
    try:
        size = response["partSize"]
        require(type(size) is int and 8 * MIB <= size <= 16 * MIB, "invalid granted part size")
        count = (body["byteSize"] + size - 1) // size
        parts = grants(response)
        require(count == response["partCount"] and set(parts) == set(range(1, count + 1)), "wrong part count")
        completed = []
        for number in range(1, count + 1):
            data = stream.read(size)
            require(len(data) == min(size, body["byteSize"] - (number - 1) * size), "truncated part")
            try:
                etag = put(parts[number], data, len(data))
            except HTTPError as error:
                error.close()
                if error.code not in (401, 403):
                    raise
                remaining = dict(scope, partNumbers=list(range(number, count + 1)))
                parts = grants(client.call(MULTIPART + "part-urls", remaining))
                etag = put(parts[number], data, len(data))
            require(etag, "missing OSS ETag")
            completed.append(dict(partNumber=number, etag=etag))
        client.call(MULTIPART + "complete", dict(body, **scope, parts=completed))
    except Exception:
        with suppress(Exception):
            client.call(MULTIPART + "abort", scope)
        raise


def upload(client):
    root = state()
    context = read(root / "sign.json")
    proof = read(root / "sign-proof.json")
    require(
        proof["runId"] == context["runId"] == run_id()
        and proof["specHash"] == context["specHash"]
        and [item["target"] for item in proof["artifacts"]] == context["targets"]
        and context["targets"],
        "wrong signing proof",
    )
    threshold = int(os.getenv("BUILDBOX_MULTIPART_THRESHOLD_BYTES", 16 * MIB))
    require(threshold >= 0, "invalid upload threshold")
    receipts = []
    for item in proof["artifacts"]:
        target = item["target"]
        require(target in TARGETS[context["platform"]], "invalid artifact target")
        path, info = package(root / "artifacts" / f"swan-release.{target}", context, item)
        suffix = f"{target}.{target}" + (".zip" if path.suffix == ".zip" else "")
        body = dict(info, fileName=suffix)
        with path.open("rb") as stream:
            if info["byteSize"] > threshold:
                multipart(client, stream, body)
            else:
                put(client.call("artifact-uploads", body), stream, info["byteSize"])
        receipts.append(dict(info, objectKey=context["artifactPrefix"] + suffix))
    return receipts


def finalize():
    client = Hawk(run_id(), "finalize")
    payload = dict(githubRunId=int(os.environ["BUILDBOX_GITHUB_RUN_ID"]), artifacts=[])
    results = [os.environ[key + "_RESULT"] for key in ("PREPARE", "COMPILE", "SIGN")]
    if "cancelled" in results:
        reason = "Buildbox workflow was cancelled"
    elif results[0] != "success":
        reason = os.getenv("FAILURE_REASON") or "prepare failed before compile"
    elif results[1] != "success":
        reason = "compile failed before signing"
    elif results[2] != "success":
        reason = "signing failed"
    else:
        try:
            client.call("callback", dict(payload, status="running"))
            receipts = upload(client)
            client.exchange()
        except Exception:
            client.call(
                "callback",
                dict(
                    payload,
                    status="failed",
                    errorCode="BUILD_FAILED",
                    errorMessage="Signed artifact restore or upload failed",
                ),
            )
            raise
        client.call("callback", dict(payload, status="succeeded", artifacts=receipts))
        return
    client.call("callback", dict(payload, status="failed", errorCode="BUILD_FAILED", errorMessage=reason))
