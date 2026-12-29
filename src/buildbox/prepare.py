import base64
import os
import re

from .core import output, read, require, run, run_id, source, temp
from .hawk import Hawk
from .spec import SHA, VERSION, export, validate


def requested():
    primary = run_id()
    ids = [part.strip() for part in (os.getenv("BUILD_RUN_IDS") or primary).split(",")]
    require(
        len(ids) <= 20
        and ids[0] == primary
        and len(set(ids)) == len(ids)
        and all(re.fullmatch("[0-9]+", item) for item in ids),
        "invalid dispatch chunk",
    )
    return [dict(build_run_id=item) for item in ids]


def repository():
    slug = os.environ["ALLOWED_SOURCE"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", slug), "invalid source repository")
    owner, name = slug.split("/")
    output(owner=owner, repository=name)


def git_auth(token):
    if not token:
        return {}
    encoded = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return dict(
        GIT_CONFIG_COUNT="1",
        GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
        GIT_CONFIG_VALUE_0=f"Authorization: Basic {encoded}",
    )


def dependencies(root):
    repos = set()
    for path in root.rglob("pubspec.*"):
        if path.name not in ("pubspec.yaml", "pubspec.lock") or path.is_symlink() or ".git" in path.parts:
            continue
        for line in path.read_text().splitlines():
            if not re.match(r"^\s*(homepage|repository|issue_tracker|documentation)\s*:", line):
                for name in re.findall(
                    r"github\.com(?::22)?[/:]boxliy/([A-Za-z0-9][\w.-]*)", line.split("#")[0]
                ):
                    repos.add(name.removesuffix(".git"))
    return sorted(repos)


def checkout(slug, ref):
    root = source()
    if ref != "local":
        token = os.getenv("SOURCE_REPO_TOKEN") or os.getenv("BUILDBOX_SOURCE_TOKEN")
        auth = git_auth(token)
        url = f"https://github.com/{slug}.git"
        if ref == "latest":
            tags = run("git", "ls-remote", "--tags", "--refs", "--sort=-version:refname", url, env=auth)
            ref = tags.splitlines()[0].split()[1] if tags else "main"
        run("git", "init", "-q", root)
        run("git", "fetch", "--depth=1", "--no-tags", url, ref, cwd=root, env=auth)
        run("git", "checkout", "--detach", "FETCH_HEAD", cwd=root)
        if token:
            for name in dependencies(root):
                dest = root / ".git/buildbox-mirrors/boxliy" / f"{name}.git"
                run(
                    "git",
                    "clone",
                    "--bare",
                    f"https://github.com/boxliy/{name}.git",
                    dest,
                    env=git_auth(os.getenv("BUILDBOX_SOURCE_TOKEN") or token),
                )
    commit = run("git", "rev-parse", "HEAD", cwd=root)
    require(
        re.fullmatch(SHA, commit) and (not re.fullmatch(SHA, ref.lower()) or commit == ref.lower()),
        "source mismatch",
    )
    return commit


def toolchain(config):
    workspace = source() / "waterfowl"
    runtime = config["assembly"]["catalog"].get("runtime", "flutter")
    if runtime == "nsh":
        version = read(workspace / "toolchain.lock.json")["nsh"]["version"]
    else:
        pin = workspace / ".fvmrc"
        version = read(pin)["flutter"] if pin.exists() else config["frozenInputs"]["flutterVersion"]
        require(runtime == "flutter" and re.fullmatch(VERSION, version), "invalid runtime")
    return dict(runtime=runtime, toolchain_version=version)


def prepare():
    runs = requested()
    matrices = {"android": [], "ios": [], "failed": []}
    allowed = os.environ["ALLOWED_SOURCE"]
    primary = {}
    for item in runs:
        current = item["build_run_id"]
        try:
            client = Hawk(current, "prepare")
            spec = client.call("spec")
            config = validate(spec, current)
            slug = re.sub(r"^(https://github.com/|git@github.com:)", "", config["sourceRepo"]).removesuffix(
                ".git"
            )
            require(slug == allowed, "unexpected source repository")
            ref = config.get("sourceRef") or config["frozenInputs"].get("sourceRef") or config["commitSha"]
            if current == run_id():
                shared_ref = ref
                commit = checkout(slug, ref)
                run("tar", "-cf", temp() / "source.tar", "-C", source().parent, source().name)
                primary = dict(platform=config["platform"], checkout_repository=slug, commit_sha=commit)
            require(ref == shared_ref, "chunk source mismatch")
            pinned = config.get("commitSha") or ""
            require(not re.fullmatch(SHA, pinned) or pinned == commit, "unexpected resolved commit")
            runtime = toolchain(config)
            if current == run_id():
                primary["flutter_version"] = runtime["toolchain_version"]
            export(spec, commit, temp() / "compile-input" / current, temp() / "sign-input" / current)
            client.call("prepare-complete", {})
            matrices[config["platform"]].append({**item, **runtime})
        except Exception:
            if current == run_id():
                raise
            matrices["failed"].append(item)
    output(**primary, requested_matrix=runs)
    for name, items in matrices.items():
        output(**{f"has_{name}": bool(items), f"{name}_matrix": items})
