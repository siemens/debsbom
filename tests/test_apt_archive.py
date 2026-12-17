# Copyright (C) 2026 Siemens
#
# SPDX-License-Identifier: MIT

import pytest

from debsbom.apt.archive import ArchiveCache
from debsbom.dpkg.package import BinaryPackage


@pytest.mark.parametrize(
    "version, filename",
    [
        ("1.0A", "tool_1.0A_amd64.deb"),
        ("1:1.0A+1", "tool_1%3a1.0A+1_amd64.deb"),
        ("1:1.0a+1", "tool_1%3a1.0a+1_amd64.deb"),
    ],
)
def test_package_file(tmp_path, version, filename):
    archive = tmp_path / f"var/cache/apt/archives/{filename}"
    archive.parent.mkdir(parents=True)
    archive.touch()
    package = BinaryPackage("tool", version, architecture="amd64")

    assert ArchiveCache(tmp_path).package_file(package) == archive
