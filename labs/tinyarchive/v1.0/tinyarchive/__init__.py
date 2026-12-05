"""tinyarchive 1.0 -- INTENTIONALLY VULNERABLE lab target for VulnFlow demos."""
import os
import subprocess
import zipfile

import yaml

__version__ = "1.0"


def extract_all(archive_path, dest_dir):
    """Extract every member of a zip archive into dest_dir."""
    with zipfile.ZipFile(archive_path) as archive:
        for member in archive.namelist():
            target = os.path.join(dest_dir, member)          # CWE-22: member name is not validated
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(member) as src, open(target, "wb") as dst:
                dst.write(src.read())


def checksum(path):
    """Return the SHA-256 checksum of a file using the system tool."""
    out = subprocess.check_output("sha256sum " + path, shell=True)   # CWE-78: path reaches a shell
    return out.split()[0].decode()


def load_manifest(text):
    """Parse an archive manifest written in YAML."""
    return yaml.load(text, Loader=yaml.Loader)                        # CWE-502: full loader on untrusted input
