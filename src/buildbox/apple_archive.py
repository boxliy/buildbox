import re
import shutil
import stat
from pathlib import Path
from zipfile import ZipFile

from .core import ValidationError, require, run


def link_target(path, target):
    require(
        not target.is_absolute()
        and ".." not in target.parts
        and "\\" not in str(target)
        and any(part.endswith(".framework") for part in path.parts[:-1]),
        "unsafe iOS link",
    )


def validate_links(app):
    require(not app.is_symlink() and app.is_dir(), "invalid app root")
    root = app.resolve()
    for path in app.rglob("*"):
        if not path.is_symlink():
            require(path.is_file() or path.is_dir(), "invalid IPA file")
            continue
        link_target(path.relative_to(app), path.readlink())
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as error:
            raise ValidationError("broken iOS link") from error
        require(
            resolved.is_relative_to(root) and not path.parent.resolve().is_relative_to(resolved),
            "unsafe iOS link",
        )


def extract_app(path, tree):
    tree.mkdir()
    links = []
    with ZipFile(path) as archive:
        for item in archive.infolist():
            if item.filename == "Payload/":
                continue
            parts = item.filename.removesuffix("/").split("/")
            require(
                len(parts) >= 2
                and parts[0] == "Payload"
                and parts[1].endswith(".app")
                and not {"", ".", ".."}.intersection(parts)
                and "\\" not in item.filename,
                "unexpected IPA entry",
            )
            extracted = tree.joinpath(*parts)
            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode):
                require(0 < item.file_size <= 4096, "invalid link size")
                extracted.parent.mkdir(parents=True, exist_ok=True)
                links.append((extracted, archive.read(item).decode()))
            else:
                archive.extract(item, tree)
                if mode & 0o111:
                    extracted.chmod(0o755)
    (app,) = (tree / "Payload").iterdir()
    for link, target in links:
        link_target(link.relative_to(app), Path(target))
        require(not link.exists(), "conflicting IPA link")
        link.symlink_to(target)
    validate_links(app)
    return app


def swift_support(app, private):
    libraries = {}
    for binary in app.rglob("libswift*.dylib"):
        if binary.parent.name != "Frameworks" or binary.is_symlink():
            continue
        require(re.fullmatch(r"libswift[\w.]+\.dylib", binary.name), "invalid Swift library")
        install_names = run("xcrun", "otool", "-D", binary).splitlines()
        require(
            any(name.strip().endswith("/" + binary.name) for name in install_names),
            "invalid Swift install name",
        )
        libraries.setdefault(binary.name, set()).update(run("xcrun", "lipo", "-archs", binary).split())
    if not libraries:
        return []
    toolchain = Path(run("xcrun", "--find", "swiftc")).parent.parent / "lib"
    output = private / "SwiftSupport"
    output.mkdir()
    for name, architectures in libraries.items():
        require(
            architectures and architectures <= {"arm64", "arm64e", "armv7", "armv7s"},
            "invalid Swift architecture",
        )
        source = next(
            (
                candidate
                for folder in ("swift", "swift-5.0")
                if (candidate := toolchain / folder / "iphoneos" / name).is_file()
            ),
            None,
        )
        require(source is not None, "missing Swift runtime")
        available = set(run("xcrun", "lipo", "-archs", source).split())
        require(architectures <= available, "missing Swift architecture")
        if architectures == available:
            shutil.copy2(source, output / name)
        else:
            flag = "-thin" if len(architectures) == 1 else "-extract"
            options = [arg for arch in sorted(architectures) for arg in (flag, arch)]
            run("xcrun", "lipo", source, *options, "-output", output / name)
    return sorted(output.iterdir())
