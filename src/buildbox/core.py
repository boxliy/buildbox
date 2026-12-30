import hashlib
import json
import math
import os
import re
import subprocess
from itertools import pairwise
from pathlib import Path


class ValidationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def integer(text):
    value = int(text)
    require(-(2**63) <= value < 2**63, "integer out of range")
    return value


def decimal(text):
    value = float(text)
    require(math.isfinite(value), "invalid number")
    return value


def parse(data):
    return json.loads(
        data, object_pairs_hook=unique, parse_constant=decimal, parse_int=integer, parse_float=decimal
    )


def canonical(value):
    if isinstance(value, dict):
        return "{" + ",".join(canonical(key) + ":" + canonical(value[key]) for key in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(canonical, value)) + "]"
    if isinstance(value, float):
        require(math.isfinite(value), "invalid number")
        if value == 0:
            return "0"
        if 1e-5 <= abs(value) < 1e-4:
            from decimal import Decimal

            return format(Decimal(str(value)), "f")
        return repr(value).replace("e-0", "e-")
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read(path):
    return parse(Path(path).read_bytes())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(canonical(value), encoding="utf-8")


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value).encode()).hexdigest()


def checksum(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def diagnostic(text, secrets=()):
    if "-----BEGIN" in text or "-----END" in text:
        return "[redacted material]"
    for value in secrets:
        if value:
            text = text.replace(value, "[redacted]")
    text = re.sub(r"https?://\S+|[\w+/=-]{64,}", "[redacted]", text)
    text = re.sub(r"(?i)\b(authorization|bearer|\w*(?:token|secret|password))\b.*", "[redacted]", text)
    return " ".join(text.split())[-1500:]


def run(*args, cwd=None, env=None, data=None, binary=False):
    excluded = {
        "HAWK_STAGE_TOKEN",
        "HAWK_BASE_URL",
        "HAWK_OIDC_AUDIENCE",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_URL",
        "SOURCE_REPO_TOKEN",
        "BUILDBOX_SOURCE_TOKEN",
    }
    environment = {key: value for key, value in os.environ.items() if key not in excluded}
    result = subprocess.run(
        args, cwd=cwd, env={**environment, **(env or {})}, capture_output=True, input=data, check=False
    )
    if result.returncode:
        hidden = [
            value
            for key, value in os.environ.items()
            if key in excluded or re.search("TOKEN|PASSWORD|SECRET|PRIVATE_KEY", key)
        ]
        hidden.extend((env or {}).values())
        if args[0] == "security":
            hidden.extend(value for flag, value in pairwise(args) if flag in ("-p", "-P", "-k"))
        detail = diagnostic(result.stderr.decode(errors="replace"), map(str, hidden))
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}): {detail}".rstrip(": "))
    return result.stdout if binary else result.stdout.decode().strip()


def output(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in values.items():
            text = value if isinstance(value, str) else canonical(value)
            require(not re.search(r"[\r\n]", text), "invalid output")
            print(f"{key}={text}", file=stream)


def temp():
    return Path(os.environ["RUNNER_TEMP"])


def run_id():
    value = os.environ["BUILDBOX_RUN_ID"]
    require(re.fullmatch("[0-9]+", value), "invalid run id")
    return value


def state():
    return temp() / "buildbox" / run_id()


def source():
    return Path(os.environ["GITHUB_WORKSPACE"]) / "aviary-source"
