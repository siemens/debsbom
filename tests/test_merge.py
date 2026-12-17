# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

import json
from pathlib import Path
import pytest

from debsbom.util.checksum import ChecksumMismatchError
from debsbom.merge.merge import DuplicateRootNodeError


def test_spdx_merge():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from spdx_tools.spdx.model.relationship import Relationship, RelationshipType
    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    # The test files are created with
    # `echo "buildah 1.28.2+ds1-3+deb12u1+b1 amd64" | debsbom -v generate --distro-name <full|minimal> --from-pkglist`
    # once with apt-cache available and once without ('full' is with cache, 'minimal' without).
    # Then the bom reference ID is was edited in the minimal SBOMs for the buildah component/package
    # to test if the ID merging works
    distro_name = "spdx-merge-package-merge"
    merger = SpdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in ["tests/data/merge-full.spdx.json", "tests/data/merge-minimal.spdx.json"]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    assert (
        Relationship(
            spdx_element_id="SPDXRef-minimal",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id=f"SPDXRef-{distro_name}",
        )
        in bom.relationships
    )
    assert (
        Relationship(
            spdx_element_id="SPDXRef-full",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id=f"SPDXRef-{distro_name}",
        )
        in bom.relationships
    )
    assert (
        Relationship(
            spdx_element_id="SPDXRef-buildah-amd64",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id="SPDXRef-minimal",
        )
        in bom.relationships
    )
    assert (
        Relationship(
            spdx_element_id="SPDXRef-buildah-amd64",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id="SPDXRef-full",
        )
        in bom.relationships
    )
    assert (
        Relationship(
            spdx_element_id="SPDXRef-buildah-amd64-different",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id="SPDXRef-minimal",
        )
        not in bom.relationships
    )


def test_cdx_merge():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from cyclonedx.model.dependency import Dependency
    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    # The test files are created with
    # `echo "buildah 1.28.2+ds1-3+deb12u1+b1 amd64" | debsbom -v generate --distro-name <full|minimal> --from-pkglist`
    # once with apt-cache available and once without ('full' is with cache, 'minimal' without).
    # Then the bom reference ID is was edited in the minimal SBOMs for the buildah component/package
    # to test if the ID merging works
    distro_name = "cdx-merge-package-merge"
    merger = CdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in ["tests/data/merge-full.cdx.json", "tests/data/merge-minimal.cdx.json"]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    distro_bom_ref = bom.metadata.component.bom_ref
    bom_ref_buildah_src = None

    for component in bom.components:
        if component.name == "full":
            bom_ref_full = component.bom_ref
        elif component.name == "minimal":
            bom_ref_minimal = component.bom_ref
        elif component.name == "buildah":
            bom_ref_buildah = component.bom_ref
        elif component.name == "golang-github-containers-buildah":
            bom_ref_buildah_src = component.bom_ref
            assert component.licenses
            license_expr = next(iter(component.licenses))
            assert license_expr.value == "Apache-2.0"
    assert bom_ref_buildah_src

    found_distro_ref = False
    found_full_ref = False
    found_minimal_ref = False
    for dependency in bom.dependencies:
        if dependency.ref == distro_bom_ref:
            assert Dependency(ref=bom_ref_full) in dependency.dependencies
            assert Dependency(ref=bom_ref_minimal) in dependency.dependencies
            found_distro_ref = True
        if dependency.ref == bom_ref_full:
            assert Dependency(ref=bom_ref_buildah) in dependency.dependencies
            found_full_ref = True
        if dependency.ref == bom_ref_minimal:
            assert Dependency(ref=bom_ref_buildah) in dependency.dependencies
            found_minimal_ref = True

    assert found_distro_ref
    assert found_full_ref
    assert found_minimal_ref


def test_cdx_hash_merge():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "cdx-merge-hash-merge"
    merger = CdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in [
        "tests/data/checksum-merge-md5.cdx.json",
        "tests/data/checksum-merge-sha256.cdx.json",
    ]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    component = next(iter(bom.components))
    assert len(component.hashes) == 2


def test_spdx_checksum_merge():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    distro_name = "spx-merge-checksum-merge"
    merger = SpdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in [
        "tests/data/checksum-merge-md5.spdx.json",
        "tests/data/checksum-merge-sha256.spdx.json",
    ]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    package = next(iter(filter(lambda p: p.name == "example-pkg", bom.packages)))
    assert len(package.checksums) == 2


def test_cdx_bad_checksum():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "cdx-merge-hash-merge"
    merger = CdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in [
        "tests/data/checksum-merge-md5.cdx.json",
        "tests/data/checksum-merge-bad.cdx.json",
    ]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    with pytest.raises(ChecksumMismatchError):
        _bom = merger.merge(docs)


def test_spdx_bad_checksum():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    distro_name = "cdx-merge-checksum-bad"
    merger = SpdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in [
        "tests/data/checksum-merge-md5.spdx.json",
        "tests/data/checksum-merge-bad.spdx.json",
    ]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())

    with pytest.raises(ChecksumMismatchError):
        _bom = merger.merge(docs)


def test_spdx_duplicate_root_merge():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from spdx_tools.spdx.model.relationship import Relationship, RelationshipType
    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    # the distro name is the same as in the to be merged SBOMs
    distro_name = "minimal"
    merger = SpdxSbomMerger(distro_name=distro_name)
    docs = []
    # merge the same SBOM to see if the duplicate root entries are detected
    for sbom in ["tests/data/merge-minimal.spdx.json", "tests/data/merge-minimal.spdx.json"]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    with pytest.raises(DuplicateRootNodeError):
        merger.merge(docs)


def test_cdx_duplicate_root_merge():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "minimal"
    merger = CdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in [
        "tests/data/merge-minimal.cdx.json",
        "tests/data/merge-minimal.cdx.json",
    ]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    with pytest.raises(DuplicateRootNodeError):
        merger.merge(docs)


def test_omit_root_spdx_merge():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from spdx_tools.spdx.model.relationship import Relationship, RelationshipType
    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    distro_name = "spdx-merge-package-merge-omit-root"
    merger = SpdxSbomMerger(distro_name=distro_name, omit_roots=True)
    docs = []
    for sbom in ["tests/data/merge-full.spdx.json", "tests/data/merge-minimal.spdx.json"]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    assert (
        Relationship(
            spdx_element_id="SPDXRef-buildah-amd64",
            relationship_type=RelationshipType.PACKAGE_OF,
            related_spdx_element_id=f"SPDXRef-{distro_name}",
        )
        in bom.relationships
    )

    assert "SPDXRef-full" not in map(lambda p: p.spdx_id, bom.packages)
    assert "SPDXRef-minimal" not in map(lambda p: p.spdx_id, bom.packages)


def test_omit_root_cdx_merge():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from cyclonedx.model.dependency import Dependency
    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "cdx-merge-package-merge"
    merger = CdxSbomMerger(distro_name=distro_name, omit_roots=True)
    docs = []
    for sbom in ["tests/data/merge-full.cdx.json", "tests/data/merge-minimal.cdx.json"]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    distro_bom_ref = bom.metadata.component.bom_ref

    for component in bom.components:
        if component.name == "buildah":
            bom_ref_buildah = component.bom_ref

    found_distro = False
    for dependency in bom.dependencies:
        if dependency.ref == distro_bom_ref:
            assert Dependency(ref=bom_ref_buildah) in dependency.dependencies
            found_distro = True

    assert found_distro

    assert "CDXRef-full" not in map(lambda c: c.bom_ref.value, bom.components)
    assert "CDXRef-minimal" not in map(lambda c: c.bom_ref.value, bom.components)


def test_spdx_merge_distro_summary():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    distro_name = "spdx-merge-summary"
    distro_summary = "A test distro summary"
    merger = SpdxSbomMerger(distro_name=distro_name, distro_summary=distro_summary)
    docs = []
    for sbom in ["tests/data/merge-full.spdx.json", "tests/data/merge-minimal.spdx.json"]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    distro_pkg = next(p for p in bom.packages if p.spdx_id == f"SPDXRef-{distro_name}")
    assert distro_pkg.summary == distro_summary


def test_spdx_merge_no_distro_summary():
    _spdx_tools = pytest.importorskip("spdx_tools")

    from debsbom.bomreader.spdxbomreader import SpdxBomFileReader
    from debsbom.merge.spdx import SpdxSbomMerger

    distro_name = "spdx-merge-no-summary"
    merger = SpdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in ["tests/data/merge-full.spdx.json", "tests/data/merge-minimal.spdx.json"]:
        docs.append(SpdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    distro_pkg = next(p for p in bom.packages if p.spdx_id == f"SPDXRef-{distro_name}")
    assert distro_pkg.summary is None


def test_cdx_merge_distro_summary():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "cdx-merge-summary"
    distro_summary = "A test distro summary"
    merger = CdxSbomMerger(distro_name=distro_name, distro_summary=distro_summary)
    docs = []
    for sbom in ["tests/data/merge-full.cdx.json", "tests/data/merge-minimal.cdx.json"]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    assert bom.metadata.component.description == distro_summary


def test_cdx_merge_no_distro_summary():
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.merge.cdx import CdxSbomMerger

    distro_name = "cdx-merge-no-summary"
    merger = CdxSbomMerger(distro_name=distro_name)
    docs = []
    for sbom in ["tests/data/merge-full.cdx.json", "tests/data/merge-minimal.cdx.json"]:
        docs.append(CdxBomFileReader(Path(sbom)).read())
    bom = merger.merge(docs)

    assert bom.metadata.component.description is None


@pytest.mark.parametrize("schema_version", ["1.4", "1.5"])
def test_cli_uses_cdx_schema_version(tmp_path, schema_version):
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.cli import setup_parser
    from debsbom.commands.merge import MergeCmd

    bomfile = tmp_path / "merged.cdx.json"
    args = setup_parser().parse_args(
        [
            "merge",
            "tests/data/merge-full.cdx.json",
            "tests/data/merge-minimal.cdx.json",
            "--out",
            str(bomfile),
            "--cdx-schema-version",
            schema_version,
        ]
    )
    MergeCmd.run(args)

    cdx_json = json.loads(bomfile.read_text())
    assert cdx_json["specVersion"] == schema_version
    assert cdx_json["$schema"].endswith(f"/bom-{schema_version}.schema.json")
