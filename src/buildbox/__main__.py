import argparse
import os
import sys
from urllib.error import HTTPError

from . import artifacts, build, material, prepare, sign, spec
from .core import ValidationError, diagnostic, output, read


def failure(error):
    if isinstance(error, HTTPError):
        return f"HTTP {error.code}"
    if isinstance(error, (RuntimeError, ValidationError)):
        return diagnostic(str(error))
    if isinstance(error, OSError):
        return f"{type(error).__name__}: {error.strerror}"
    if isinstance(error, ValueError) and str(error) == "wrong_password":
        return "wrong_password"
    return type(error).__name__


def main(argv=None):
    parser = argparse.ArgumentParser(prog="buildbox")
    commands = parser.add_subparsers(dest="command", required=True)
    actions = {
        "requested-runs": lambda: output(requested_matrix=prepare.requested()),
        "repository": prepare.repository,
        "prepare": prepare.prepare,
        "finalize": artifacts.finalize,
        "validate-material": material.validate_material,
    }
    for name in actions:
        commands.add_parser(name)
    for name in ("build", "sign"):
        commands.add_parser(name).add_argument("platform", choices=spec.TARGETS)
    commands.add_parser("spec-identity").add_argument("path")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == "spec-identity":
            document = read(args.path)
            print(spec.identity(spec.validate(document, document["runId"])))
        elif args.command == "build":
            build.build(args.platform)
        elif args.command == "sign":
            sign.sign(args.platform)
        else:
            return actions[args.command]() or 0
    except Exception as error:
        detail = failure(error)
        if error.__cause__:
            detail += ": " + failure(error.__cause__)
        print(f"buildbox {args.command} failed: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
