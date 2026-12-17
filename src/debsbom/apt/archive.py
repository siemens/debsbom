# Copyright (C) 2026 Siemens
#
# SPDX-License-Identifier: MIT

from pathlib import Path
from urllib.parse import quote

from ..dpkg.package import BinaryPackage

_APT_ARCHIVES = Path("var/cache/apt/archives")


class ArchiveCache:

    def __init__(self, root: Path):
        """Create an apt cache archive for the given root directory."""
        self.root = root.resolve()
        self.archives_dir = self.root / _APT_ARCHIVES

    def package_file(self, package: BinaryPackage) -> Path | None:
        """Return the archive of the package if it is a regular file inside the root."""
        # apt stores the files in a slightly non-standard way: it is urlencoded, but does not correctly encode "+" as it should for paths
        # It writes the epoch colon as "%3a" and keeps the case of the version.
        filename = (
            quote(f"{package.name}_{package.version}_{package.architecture}.deb")
            .replace("%3A", "%3a")
            .replace("%2B", "+")
        )
        try:
            full_path = (self.archives_dir / filename).resolve(strict=True)
        except (OSError, RuntimeError):  # RuntimeError: symlink loop on Python < 3.13
            return None
        # links are resolved on the host, so they may point out of the root
        if full_path.is_relative_to(self.root) and full_path.is_file():
            return full_path
        else:
            return None
