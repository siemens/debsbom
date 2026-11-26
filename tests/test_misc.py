# Copyright (C) 2026 Siemens
#
# SPDX-License-Identifier: MIT

import pytest

from debsbom.util.checksum import ChecksumAlgo, calculate_checksums
from debsbom.util.omnibor import artifact_id
from debsbom.util.swh import swh_id
from pathlib import Path


@pytest.mark.parametrize(
    "algo, length",
    [
        (ChecksumAlgo.MD5SUM, 32),
        (ChecksumAlgo.SHA1SUM, 40),
        (ChecksumAlgo.SHA256SUM, 64),
        (ChecksumAlgo.SHA512SUM, 128),
    ],
)
def test_digest_length(algo, length):
    assert algo.digest_length() == length
    assert len(calculate_checksums(b"", [algo])[algo]) == length


def test_artifact_id():
    artifact = Path("tests/data/artifact.txt")

    aid = artifact_id(artifact)
    assert (
        aid
        # reference created with omnibor-rs
        == "gitoid:blob:sha256:cb16a7604bae14bc2d888df559984c2c60920a65c8f4645a7583aa0f1dee8341"
    )


def test_swhid():
    artifact = Path("tests/data/artifact.txt")

    artifact_id = swh_id(artifact)
    # reference created with swhid-rs
    assert artifact_id == "swh:1:cnt:4431b185ad78f191f7002a1756538aaa4fe12908"
