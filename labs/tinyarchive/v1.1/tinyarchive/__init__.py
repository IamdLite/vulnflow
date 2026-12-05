"""tinyarchive 1.1 -- fixed release of the VulnFlow lab target."""
import hashlib
import os
import zipfile

import yaml

__version__ = "1.1"


def extract_all(archive_path, dest_dir):
    """Extract every member of a zip archive into dest_dir, refusing paths that escape it."""
    root = os.path.realpath(dest_dir)
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.namelist():
            target = os.path.realpath(os.path.join(root, member))
            if os.path.commonpath([root, target]) != root:
                raise ValueError(f"unsafe archive member: {member!r}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(member) as src, open(target, "wb") as dst:
                dst.write(src.read())


def checksum(path):
    """Return the SHA-256 checksum of a file (no shell involved)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def load_manifest(text):
    """Parse an archive manifest written in YAML (plain data only)."""
    return yaml.safe_load(text)
