# Copyright (C) 2026 Siemens
#
# SPDX-License-Identifier: MIT

import json
import pytest
from collections import defaultdict
from debsbom.commands.enrich import EnrichCmd
from debsbom.download.download import PackageDownloader
from debsbom.download.resolver import PersistentResolverCache
from debsbom.enrich import Enricher
from debsbom.resolver.resolver import PackageResolver
from debsbom.sbom import SBOMType
from debsbom.snapshot.client import SnapshotDataLake, UpstreamResolver
from pathlib import Path


@pytest.fixture
def enrich_sbom():
    def _enrich(tmpdir, http_session, sbom_type: SBOMType, base_filename: str):
        if sbom_type == SBOMType.SPDX:
            _spdx_tools = pytest.importorskip("spdx_tools")
            sbom_file = Path(f"tests/data/{base_filename}.spdx.json")
        elif sbom_type == SBOMType.CycloneDX:
            _cyclonedx = pytest.importorskip("cyclonedx")
            sbom_file = Path(f"tests/data/{base_filename}.cdx.json")
        else:
            raise RuntimeError("unknown SBOM type")

        pkg_resolver = PackageResolver.create(sbom_file)
        enricher = Enricher.create_from_reader(
            pkg_resolver,
            with_checksums=True,
            with_omniborid=True,
            with_swhid=True,
            with_download_loc=True,
        )

        incomplete = list(enricher.incomplete_components())
        pkgs = dict(
            map(
                lambda p: (pkg_resolver.create_package(p), p),
                filter(pkg_resolver.is_debian_pkg, incomplete),
            )
        )
        assert len(pkgs) == 1

        downloader = PackageDownloader(Path(tmpdir) / "downloads", session=http_session)

        sdl = SnapshotDataLake()
        dl_results = EnrichCmd._download_packages(
            downloader,
            UpstreamResolver(sdl, PersistentResolverCache(Path(tmpdir) / "downloads" / "cache")),
            list(pkgs.keys()),
            False,
            False,
        )

        pkg_paths = defaultdict(list)
        for res in dl_results:
            pkg_paths[res.package].append((res.path, res.source))

        for pkg, paths in pkg_paths.items():
            enricher.enrich_component(pkgs[pkg], paths)

        return enricher.document

    return _enrich


@pytest.mark.parametrize("sbom_type", list(SBOMType))
@pytest.mark.online
def test_enrich_binary(tmpdir, http_session, sbom_type, enrich_sbom):
    document = enrich_sbom(tmpdir, http_session, sbom_type, "enrich")
    if sbom_type == SBOMType.SPDX:
        assert any([p.name == "debsbom" for p in document.packages])
        for package in document.packages:
            if package.name == "debsbom":
                assert len(package.checksums) == 4
                assert any(
                    [
                        ref.reference_type == "gitoid"
                        and ref.locator
                        == "gitoid:blob:sha256:75576edffe8dddbacd14dc19be3db7b153830146ac46e1863e23c517a8b3fc54"
                        for ref in package.external_references
                    ]
                )
                assert any(
                    [
                        ref.reference_type == "swh"
                        and ref.locator == "swh:1:cnt:b6cce72c3dd4e742096d2a48b880c6243c4adda2"
                        for ref in package.external_references
                    ]
                )
                assert (
                    package.download_location
                    == "https://snapshot.debian.org/file/8f18211ccd48cb2a170e6ccd41612d4bb081d37d/debsbom_0.10.1-1~bpo13+1_all.deb"
                )
    elif sbom_type == SBOMType.CycloneDX:
        from cyclonedx.model import ExternalReference, ExternalReferenceType
        from cyclonedx.model.component import OmniborId, Swhid
        from sortedcontainers import SortedSet

        assert len(document.components) == 1
        component = document.components[0]
        assert len(component.hashes) == 4
        assert component.omnibor_ids == SortedSet(
            [
                OmniborId(
                    "gitoid:blob:sha256:75576edffe8dddbacd14dc19be3db7b153830146ac46e1863e23c517a8b3fc54"
                )
            ]
        )
        assert component.swhids == SortedSet(
            [Swhid("swh:1:cnt:b6cce72c3dd4e742096d2a48b880c6243c4adda2")]
        )
        assert any(
            [
                ref.type == ExternalReferenceType.DISTRIBUTION
                and ref.url
                == "https://snapshot.debian.org/file/8f18211ccd48cb2a170e6ccd41612d4bb081d37d/debsbom_0.10.1-1~bpo13+1_all.deb"
                for ref in component.external_references
            ]
        )


@pytest.mark.parametrize("sbom_type", list(SBOMType))
@pytest.mark.online
def test_enrich_source(tmpdir, http_session, sbom_type, enrich_sbom):
    document = enrich_sbom(tmpdir, http_session, sbom_type, "enrich-src")
    if sbom_type == SBOMType.SPDX:
        assert any([p.name == "debsbom" for p in document.packages])
        for package in document.packages:
            if package.name == "debsbom":
                assert len(package.checksums) == 4
                assert any(
                    [
                        ref.reference_type == "gitoid"
                        and ref.locator
                        == "gitoid:blob:sha256:713eb660998d709f05295550acfce588d8d5c3a2035880619ac9414e789ba8f5"
                        for ref in package.external_references
                    ]
                )
                assert any(
                    [
                        ref.reference_type == "swh"
                        and ref.locator == "swh:1:cnt:48a5dfc43c7f55815ec43f882f94bc66e2c1b012"
                        for ref in package.external_references
                    ]
                )
                assert (
                    package.download_location
                    == "https://snapshot.debian.org/file/ce4824c356e157da770f9b20ba57676052ce92ce/debsbom_0.10.1-1~bpo13+1.dsc"
                )
    elif sbom_type == SBOMType.CycloneDX:
        from cyclonedx.model import ExternalReference, ExternalReferenceType
        from cyclonedx.model.component import OmniborId, Swhid
        from sortedcontainers import SortedSet

        assert len(document.components) == 1
        component = document.components[0]
        assert len(component.hashes) == 4
        assert component.omnibor_ids == SortedSet(
            [
                OmniborId(
                    "gitoid:blob:sha256:713eb660998d709f05295550acfce588d8d5c3a2035880619ac9414e789ba8f5"
                )
            ]
        )
        assert component.swhids == SortedSet(
            [Swhid("swh:1:cnt:48a5dfc43c7f55815ec43f882f94bc66e2c1b012")]
        )
        assert any(
            [
                ref.type == ExternalReferenceType.DISTRIBUTION
                and ref.url
                == "https://snapshot.debian.org/file/ce4824c356e157da770f9b20ba57676052ce92ce/debsbom_0.10.1-1~bpo13+1.dsc"
                for ref in component.external_references
            ]
        )


# 1.6 is the oldest version that can hold OmniBOR IDs and SWHIDs
@pytest.mark.parametrize("version, expected", [("1.5", "1.6"), ("1.6", "1.6")])
def test_cli_cdx_spec_version(tmp_path, monkeypatch, version, expected):
    _cyclonedx = pytest.importorskip("cyclonedx")

    from debsbom.bomreader.cdxbomreader import CdxBomFileReader
    from debsbom.bomwriter.bomwriter import BomWriter, SerializerOpts
    from debsbom.cli import setup_parser

    sbom = tmp_path / "in.cdx.json"
    BomWriter.create(SBOMType.CycloneDX).write_to_file(
        CdxBomFileReader(Path("tests/data/enrich.cdx.json")).read(),
        sbom,
        validate=False,
        opts=SerializerOpts.create(SBOMType.CycloneDX, version),
    )
    # Download nothing, so that the test runs offline
    monkeypatch.setattr(EnrichCmd, "_download_packages", lambda *args: [])

    bomfile = tmp_path / "enriched.cdx.json"
    args = setup_parser().parse_args(
        ["enrich", str(sbom), str(bomfile), "--outdir", str(tmp_path / "downloads")]
    )
    EnrichCmd.run(args)

    after = json.loads(bomfile.read_text())
    assert after["specVersion"] == expected
    assert after["$schema"].endswith(f"/bom-{expected}.schema.json")


def test_cli_resolves_incomplete_packages(tmp_path, monkeypatch):
    # SPDX, as cyclonedx-python-lib 9 cannot write the CycloneDX 1.7 fixture
    _spdx_tools = pytest.importorskip("spdx_tools")

    from debsbom.cli import setup_parser
    from debsbom.download.resolver import Resolver

    class OfflineResolver(Resolver):
        def __init__(self):
            super().__init__()
            self.requested = []

        def resolve(self, p):
            self.requested.append(p.name)
            return []

    resolver = OfflineResolver()
    monkeypatch.setattr(EnrichCmd, "_create_default_resolver", lambda *args: resolver)

    args = setup_parser().parse_args(
        [
            "enrich",
            "tests/data/enrich.spdx.json",
            str(tmp_path / "enriched.spdx.json"),
            "--outdir",
            str(tmp_path / "downloads"),
        ]
    )
    EnrichCmd.run(args)

    assert resolver.requested == ["debsbom"]
