#!/usr/bin/env python3
"""Extract the complete license/notice files from locked source inputs.

The runtime source cache contains immutable, hash-verified archives.  This
helper only copies regular files whose names identify them as legal notices;
it never follows archive symlinks or writes outside the requested output.
Raw locked inputs (vpnc-script and the CA bundle) are copied as source records
because they are not tar archives and their license is carried in the source
header/distribution metadata rather than a separate archive member.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path, PurePosixPath


LICENSE_NAME = re.compile(
    r"(?:^|[-_. ])(?:copying(?:\.lesser)?|licen[cs]e?s?|notices?|unlicense)"
    r"(?:$|[-_. ]|v[0-9])",
    re.IGNORECASE,
)


def safe_member_name(name: str) -> Path | None:
    candidate = PurePosixPath(name)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    return Path(*candidate.parts)


def is_license_name(name: str) -> bool:
    return bool(LICENSE_NAME.search(Path(name).name))


def extract_archive(archive: Path, destination: Path) -> int:
    count = 0
    with tarfile.open(archive, mode="r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile() or not is_license_name(member.name):
                continue
            relative = safe_member_name(member.name)
            if relative is None:
                raise SystemExit(f"unsafe license member path: {member.name}")
            # Keep source-relative names, while making the destination unique
            # for each package.  Never extract symlinks or hard links.
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise SystemExit(f"cannot read license member: {member.name}")
            with target.open("wb") as out:
                shutil.copyfileobj(source, out)
            os.chmod(target, 0o444)
            count += 1
    return count


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("usage: extract-openconnect-license-texts.py LOCK SOURCE_ROOT OUTPUT")
    lock_path, source_root, output_root = map(Path, sys.argv[1:])
    lock = json.loads(lock_path.read_text())
    source_root = source_root.resolve()
    output_root = output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    items = [("openconnect", lock["openConnect"]), ("vpncScript", lock["vpncScript"])]
    items.extend((item["name"], item) for item in lock["dependencies"])

    for name, item in items:
        source = source_root / name
        if not source.is_file() or source.is_symlink():
            raise SystemExit(f"missing locked source input: {name}")
        destination = output_root / name
        if destination.exists():
            shutil.rmtree(destination)
        destination.mkdir(parents=True)
        extracted = 0
        is_archive = tarfile.is_tarfile(source)
        try:
            if is_archive:
                extracted = extract_archive(source, destination)
        except tarfile.TarError as exc:
            raise SystemExit(f"invalid locked source archive {name}: {exc}") from exc
        if is_archive and extracted == 0:
            raise SystemExit(f"locked source archive has no identifiable license text: {name}")
        if not is_archive:
            # Preserve the complete raw source for non-archive inputs.  This
            # includes the vpnc-script license header and the CA bundle's
            # distribution notice; no synthetic/fake license text is created.
            target = destination / f"{name}.source"
            shutil.copyfile(source, target)
            os.chmod(target, 0o444)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
