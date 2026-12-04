# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from collections.abc import Callable
from datetime import datetime, timezone, date
from importlib.metadata import version
import json
import os
from pathlib import Path
import pytest
import shutil
import subprocess
from urllib.parse import urlparse
from uuid import UUID, uuid4
from debian import deb822
from io import TextIOWrapper
from packageurl import PackageURL
from email.utils import parseaddr
import re

from debsbom.apt.cache import ExtendedStates, Repository
from debsbom.apt import cache as apt_cache
from debsbom.bomwriter.bomwriter import BomWriter, SerializerOpts
from debsbom.dpkg.package import ChecksumAlgo
from debsbom.util.compression import Compression
from debsbom.generate import Debsbom, SBOMType
from debsbom.generate.generate import DistroArchUnknownError
from debsbom.sbom import BOM_Standard


class DebsbomLegacyProxy(Debsbom):
    def __init__(self, sbom_types: set[SBOMType] | list[SBOMType] = [SBOMType.SPDX], **kwargs):
        super().__init__(**kwargs)
        self._sbom_types = sbom_types

    def generate(
        self,
        out: str,
        progress_cb: Callable[[int, int, str], None] | None = None,
        validate: bool = False,
        pkgs_stream: TextIOWrapper | None = None,
    ):
        self.scan(pkgs_stream)
        for t in self._sbom_types:
            outfile = out
            if not outfile.endswith(f".{t}.json"):
                outfile += f".{t}.json"
            bom = super().generate(t, progress_cb)
            BomWriter.create(t).write_to_file(bom, Path(outfile), validate)

        # smoke test: try all output formats & CDX format versions
        # intedended to find serialization errors resulting from incorrect
        # model creation -- the BOM libraries don't do strict type checking
        for t in self._sbom_types:
            bom = super().generate(t, progress_cb)
            outfile = out.rstrip(f",{t}.json")
            if t == SBOMType.CycloneDX:
                import debsbom.bomwriter.cdxbomwriter as cdxbomwriter
                import cyclonedx.schema as cdx_schema

                variations = (
                    (
                        ext,
                        cdxbomwriter.CdxSerializerOpts(
                            cdx_schema_version=sv.to_version(), output_format=ext
                        ),
                    )
                    for sv in cdx_schema.SchemaVersion
                    for ext in cdxbomwriter.output_format_map.keys()
                    if sv > cdx_schema.SchemaVersion.V1_2 or ext != "json"
                )
            elif t == SBOMType.SPDX:
                import debsbom.bomwriter.spdxbomwriter as spdxbomwriter

                variations = (
                    (ext, spdxbomwriter.SpdxSerializerOpts(output_format=ext))
                    for ext in spdxbomwriter.output_format_map.keys()
                )
            else:
                variations = ()
            for ext, so in variations:
                BomWriter.create(t).write_to_file(bom, Path(outfile + "." + ext), validate, so)


@pytest.fixture
def sbom_generator():
    def setup_sbom_generator(
        test_root: Path,
        uuid: UUID | None = None,
        timestamp: datetime | None = None,
        with_licenses: bool = False,
        sbom_types: list[SBOMType] = [SBOMType.CycloneDX, SBOMType.SPDX],
        distro_supplier: str | None = None,
        recommends_deps: bool = True,
        suggests_deps: bool = False,
        artifact: Path | None = None,
        bsi_tr_031893: bool = False,
    ) -> Debsbom:
        url = urlparse("http://example.org")
        if uuid is None:
            uuid = uuid4()
        if timestamp is None:
            timestamp = datetime(1970, 1, 1, tzinfo=timezone.utc)

        return DebsbomLegacyProxy(
            distro_name="pytest-distro",
            distro_arch="amd64",
            distro_supplier=distro_supplier,
            sbom_types=sbom_types,
            root=str(test_root),
            spdx_namespace=url,
            cdx_serialnumber=uuid,
            timestamp=timestamp,
            with_licenses=with_licenses,
            recommends_deps=recommends_deps,
            suggests_deps=suggests_deps,
            artifact=artifact,
            bsi_tr_031893=bsi_tr_031893,
        )

    return setup_sbom_generator


@pytest.fixture
def arch_native_root(tmp_path):
    root = tmp_path / "root"
    shutil.copytree("tests/root/arch-detect", root)
    (root / "var/lib/dpkg/arch-native").write_text("riscv64\n", encoding="utf-8")
    return root


def test_tree_generation(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    timestamp = datetime(1970, 1, 1, tzinfo=timezone.utc)
    uuid = uuid4()
    dbom = sbom_generator("tests/root/tree", uuid, timestamp)
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        assert spdx_json["SPDXID"] == "SPDXRef-DOCUMENT"
        assert spdx_json["creationInfo"] == {
            "created": timestamp.isoformat().replace("+00:00", "Z"),
            "creators": ["Tool: debsbom-{}".format(version("debsbom"))],
        }
        assert spdx_json["documentNamespace"] == "http://example.org"
        assert len(spdx_json["packages"]) == 21
        assert len(spdx_json["relationships"]) == 66
    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        assert len(cdx_json["components"]) == 20  # 14 binary + 6 source
        deps_total = 0
        for dep_entry in cdx_json["dependencies"]:
            if dep_entry.get("dependsOn"):
                deps_total += len(dep_entry["dependsOn"])
        assert deps_total == 65
        assert cdx_json["serialNumber"] == "urn:uuid:{}".format(uuid)


def test_default_spdx_creation_timestamp_has_timezone():
    pytest.importorskip("spdx_tools")

    from debsbom.generate.spdx import make_creation_info

    creation_info = make_creation_info("pytest-distro")

    assert creation_info.created.utcoffset() is not None


@pytest.mark.parametrize(
    ("schema_version", "expected_schema_version"),
    [("1.6", "1.6"), ("latest", None)],
)
def test_cdx_schema_version_selection(schema_version, expected_schema_version):
    pytest.importorskip("cyclonedx")

    import cyclonedx.schema as cdx_schema

    opts = SerializerOpts.create(SBOMType.CycloneDX, schema_version)

    expected = (
        max(cdx_schema.SchemaVersion)
        if expected_schema_version is None
        else cdx_schema.SchemaVersion.from_version(expected_schema_version)
    )
    assert opts.cdx_schema_version == expected


def test_dependency_generation(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/dependency")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]
        assert {
            "spdxElementId": "SPDXRef-libc6-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-libc6-amd64",
            "relatedSpdxElement": "SPDXRef-libgcc-s1-amd64",
            "relationshipType": "DEPENDS_ON",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-glibc-2.36-9.deb12u10-srcpkg",
            "relatedSpdxElement": "SPDXRef-libc6-amd64",
            "relationshipType": "GENERATES",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-libgcc-s1-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-libgcc-s1-amd64",
            "relatedSpdxElement": "SPDXRef-libc6-amd64",
            "relationshipType": "DEPENDS_ON",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-gcc-12-12.2.0-14.deb12u1-srcpkg",
            "relatedSpdxElement": "SPDXRef-libgcc-s1-amd64",
            "relationshipType": "GENERATES",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "DESCRIBES",
        } in relationships
    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        deps = cdx_json["dependencies"]
        libc_ref = "pkg:deb/debian/libc6@2.36-9%2Bdeb12u10?arch=amd64"
        libgcc_s1_ref = "pkg:deb/debian/libgcc-s1@12.2.0-14%2Bdeb12u1?arch=amd64"
        glibc_src_ref = "pkg:deb/debian/glibc@2.36-9%2Bdeb12u10?arch=source"
        gcc_src_ref = "pkg:deb/debian/gcc-12@12.2.0-14%2Bdeb12u1?arch=source"
        assert {
            "dependsOn": [glibc_src_ref, libgcc_s1_ref],
            "ref": libc_ref,
        } in deps
        assert {
            "dependsOn": [gcc_src_ref, libc_ref],
            "ref": libgcc_s1_ref,
        } in deps
        assert {
            "dependsOn": [libc_ref, libgcc_s1_ref],
            "ref": "CDXRef-pytest-distro",
        } in deps


def test_distro_arch_derived_from_dpkg_status():
    dbom = Debsbom(distro_name="pytest-distro", root="tests/root/arch-detect")

    dbom.scan()

    assert dbom.distro_arch == "arm64"


def test_arch_native_file_overrides_status(arch_native_root):
    dbom = Debsbom(distro_name="pytest-distro", root=arch_native_root)

    dbom.scan()

    assert dbom.distro_arch == "riscv64"


def test_explicit_distro_arch_overrides_rootfs(arch_native_root):
    dbom = Debsbom(distro_name="pytest-distro", root=arch_native_root, distro_arch="s390x")

    dbom.scan()

    assert dbom.distro_arch == "s390x"


def test_distro_arch_unknown_without_dpkg_package():
    dbom = Debsbom(distro_name="pytest-distro", root="tests/root/dependency")

    with pytest.raises(DistroArchUnknownError):
        dbom.scan()


def test_standard_bom(tmpdir):
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = Debsbom(
        distro_name="pytest-distro",
        distro_arch="amd64",
        root="tests/root/dependency",
        spdx_namespace=urlparse("http://example.org"),
        cdx_serialnumber=uuid4(),
        timestamp=datetime(1970, 1, 1, tzinfo=timezone.utc),
        cdx_standard=BOM_Standard.STANDARD_BOM,
    )
    dbom.scan()
    outdir = Path(tmpdir)
    bom = dbom.generate(SBOMType.CycloneDX)
    bomfile = outdir / "sbom.cdx.json"
    BomWriter.create(SBOMType.CycloneDX).write_to_file(bom, bomfile, validate=True)
    with open(bomfile) as file:
        cdx_json = json.loads(file.read())
        s_bom = cdx_json["definitions"]["standards"][0]
        assert s_bom["bom-ref"] == "standard-bom"
        assert s_bom["owner"] == "Siemens AG"


def test_homepage_regression(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/homepage-lowercase")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    # if we get here the validation should have caught uppercase letters
    # in the hostname, but we make sure it is lowercase nonetheless
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        for package in packages:
            if package["name"] == "r-recommended":
                assert package["homepage"] == "http://www.r-project.org/"


def test_apt_source_pkg(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/apt-sources")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        assert next(
            filter(lambda p: p["SPDXID"].endswith("binutils-arm-none-eabi-amd64"), packages)
        )
        for pkg in packages:
            if pkg["SPDXID"].endswith("binutils-2.40-2-srcpkg"):
                assert pkg["supplier"] != "NOASSERTION"
                assert {
                    "algorithm": "MD5",
                    "checksumValue": "6adb372f47c7b4b980d6c0bffae3f691",
                } in pkg["checksums"]
                assert {
                    "algorithm": "SHA256",
                    "checksumValue": "cd75da7829d819189ba6154d408666373b307e222b393223804c4c4a7156f421",
                } in pkg["checksums"]
                externalRefs = pkg["externalRefs"]
                assert len(externalRefs) == 2
                for ref in externalRefs:
                    if ref["referenceType"] == "vcs":
                        assert (
                            ref["referenceLocator"]
                            == "https://salsa.debian.org/toolchain-team/binutils.git"
                        )
            if pkg["SPDXID"].endswith("binutils-arm-none-eabi-amd64"):
                assert {
                    "algorithm": "MD5",
                    "checksumValue": "041580298095f940c2c9c130e0d6e149",
                } in pkg["checksums"]
                assert {
                    "algorithm": "SHA256",
                    "checksumValue": "c8f9da2a434366bfe5a66a8267cb3b1df028f1d95278715050c222b43e1c221c",
                }
    with open(outdir / "sbom.cdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["components"]
        for pkg in packages:
            if pkg["bom-ref"].endswith("binutils@2.40-2?arch=source"):
                externalRefs = pkg["externalReferences"]
                assert len(externalRefs) == 2
                for ref in externalRefs:
                    if ref["type"] == "vcs":
                        assert ref["url"] == "https://salsa.debian.org/toolchain-team/binutils.git"


def test_apt_pkgs_stream(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/apt-sources")
    with open("tests/data/pkgs-stream", "r") as stream:
        outdir = Path(tmpdir)
        dbom.generate(str(outdir / "sbom"), validate=True, pkgs_stream=stream)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
    packages = spdx_json["packages"]
    binutils_bpf = next(filter(lambda p: p["SPDXID"].endswith("binutils-bpf-amd64"), packages))
    assert binutils_bpf["versionInfo"] == "2.40-2+1"
    assert binutils_bpf["summary"].startswith("GNU binary")
    assert binutils_bpf["supplier"].startswith("Organization:")

    bu_bpf_src = next(filter(lambda p: p["SPDXID"].endswith("binutils-bpf-10-srcpkg"), packages))
    assert bu_bpf_src["versionInfo"] == "10"
    assert bu_bpf_src["summary"].startswith("Debian source")
    assert bu_bpf_src["supplier"].startswith("Organization: Debian GCC")


def test_apt_extended_states():
    es = ExtendedStates.from_file("tests/root/apt-sources/var/lib/apt/extended_states")
    assert not es.is_manual("binutils-arm-none-eabi", "amd64")
    # no information about riscv64, assume manual
    assert es.is_manual("binutils-bpf", "amd64")

    noes = ExtendedStates(set(), set())
    assert noes.is_manual("foo", "amd64")


@pytest.mark.parametrize("origin", ["Debian", "Local"])
def test_apt_cache_parsing(origin):
    apt_lists_dir = "tests/root/apt-sources/var/lib/apt/lists"
    repos = list(Repository.from_apt_cache(apt_lists_dir))
    deb_repo = next(filter(lambda r: r.origin == origin, repos))
    src_pkgs = list(deb_repo.sources(lambda p: p.name == "binutils"))
    assert len(src_pkgs) == 1
    # this data is only available in apt sources deb822 data
    assert "binutils-for-host" in src_pkgs[0].binaries
    assert (
        src_pkgs[0].checksums[ChecksumAlgo.SHA256SUM]
        == "cd75da7829d819189ba6154d408666373b307e222b393223804c4c4a7156f421"
    )


def test_apt_release_is_parsed_as_utf8(c_ctype_locale):
    repositories = list(Repository.from_apt_cache("tests/root/utf8-apt-lists"))

    assert len(repositories) == 1
    assert repositories[0].description == "Şule Çiğdem Işıl ÖĞÜTÇÜ repository"


compressions = ["bzip2", "gzip", "xz", "zstd", "lz4"]


@pytest.mark.parametrize("tool", compressions)
def test_apt_lists_compression(tmpdir, sbom_generator, tool):
    import shutil

    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    if shutil.which(tool) is None:
        pytest.skip(f"{tool} utility is not installed")

    comp = Compression.from_tool(tool)

    # create a temporary rootfs copied from tests/root/apt-sources and
    # compress the _Sources and _Packages there
    root = tmpdir / f"root-{comp.tool}"
    base = Path("tests/root/apt-sources")
    in_release_file = "deb.debian.org_debian_dists_bookworm_InRelease"
    lists_dir = root / "var/lib/apt/lists"
    os.makedirs(lists_dir)
    dpkg_dir = root / "var/lib/dpkg"
    os.makedirs(dpkg_dir)
    # simply symlink the InRelease and status file
    os.symlink(
        (base / f"var/lib/apt/lists/{in_release_file}").resolve(), lists_dir / in_release_file
    )
    os.symlink((base / "var/lib/dpkg/status").resolve(), dpkg_dir / "status")
    sources_file = "var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_main_source_Sources"
    binaries_file = (
        "var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages"
    )
    with open(root / sources_file + comp.fileext, "w") as f, open(base / sources_file) as in_f:
        compressor = subprocess.Popen(
            [comp.tool] + comp.compress,
            stdin=in_f,
            stdout=f,
        )
        _, stderr = compressor.communicate()
        assert compressor.wait() == 0
    with open(root / binaries_file + comp.fileext, "w") as f, open(base / binaries_file) as in_f:
        compressor = subprocess.Popen(
            [comp.tool] + comp.compress,
            stdin=in_f,
            stdout=f,
        )
        _, stderr = compressor.communicate()
        assert compressor.wait() == 0

    dbom = sbom_generator(root)
    dbom.generate(str(tmpdir / "sbom"), validate=True)
    with open(tmpdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        assert next(
            filter(lambda p: p["SPDXID"].endswith("binutils-arm-none-eabi-amd64"), packages)
        )
        for pkg in packages:
            if pkg["SPDXID"].endswith("-srcpkg"):
                assert pkg["supplier"] != "NOASSERTION"
            if pkg["SPDXID"].endswith("binutils-arm-none-eabi-amd64"):
                assert {
                    "algorithm": "MD5",
                    "checksumValue": "041580298095f940c2c9c130e0d6e149",
                } in pkg["checksums"]
                assert {
                    "algorithm": "SHA512",
                    "checksumValue": "98432f5466d899b96031702e3bb3d75b398a691b295bc248edbc5254f5460f1f4affce98246e95cd51f10e09636e7cdee0b6df2423842179314236485b3fb1d1",
                } in pkg["checksums"]


def test_pkglist_apt_cache(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/apt-sources")
    with open("tests/data/pkgs-custom-stream", "r") as stream:
        outdir = Path(tmpdir)
        dbom.generate(str(outdir / "sbom"), validate=True, pkgs_stream=stream)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
    packages = spdx_json["packages"]
    binutils_bpf = next(filter(lambda p: p["SPDXID"].endswith("binutils-bpf-amd64"), packages))
    assert binutils_bpf["versionInfo"] == "2.40-2+1-custom"
    # make sure we have no additional information
    assert binutils_bpf["supplier"] == "NOASSERTION"


@pytest.mark.parametrize("tool", [None] + compressions)
def test_apt_installer_index(tmp_path, tool):
    comp = Compression.from_tool(tool)
    if shutil.which(comp.tool) is None:
        pytest.skip(f"{comp.tool} utility is not installed")

    # create an apt lists directory with (compressed) regular and installer indexes
    base = Path("tests/root/apt-sources/var/lib/apt/lists").resolve()
    repo_base = "deb.debian.org_debian_dists_bookworm"
    os.symlink(base / f"{repo_base}_InRelease", tmp_path / f"{repo_base}_InRelease")
    for index in ["binary-amd64", "debian-installer_binary-amd64"]:
        src = base / f"{repo_base}_main_{index}_Packages"
        with open(src) as in_f, open(tmp_path / (src.name + comp.fileext), "w") as f:
            subprocess.run([comp.tool] + comp.compress, stdin=in_f, stdout=f, check=True)

    repo = next(Repository.from_apt_cache(tmp_path))
    # apt records automatically installed arch all packages with the native arch
    ext_states = ExtendedStates(
        {("anna", "amd64"), ("binutils-arm-none-eabi", "amd64"), ("di-utils-shell", "amd64")},
        {"amd64"},
    )
    binpkgs = list(repo.binpackages(ext_states=ext_states))
    assert sorted((p.name, str(p.version), p.architecture) for p in binpkgs) == [
        ("anna", "1.91", "amd64"),
        ("binutils-arm-none-eabi", "2.40-2+18+b1", "amd64"),
        ("binutils-bpf", "2.40-2+1", "amd64"),
        ("busybox-udeb", "1:1.35.0-4+b5", "amd64"),
        ("di-utils-shell", "1.146", "all"),
        ("libc6-udeb", "2.36-9+deb12u13", "amd64"),
        ("libdebian-installer4-udeb", "0.124", "amd64"),
    ]
    assert {p.distro for p in binpkgs} == {"bookworm"}
    assert {p.name for p in binpkgs if not p.manually_installed} == {
        "anna",
        "binutils-arm-none-eabi",
        "di-utils-shell",
    }

    packages = {p.name: p for p in binpkgs}
    anna = packages["anna"]
    assert anna.maintainer == "Debian Install System Team <debian-boot@lists.debian.org>"
    assert anna.description == "anna's not nearly apt, but for the Debian installer, it will do"
    assert anna.checksums == {
        ChecksumAlgo.MD5SUM: "3d5907a943fdb1d5cfa589375fb2f78b",
        ChecksumAlgo.SHA256SUM: "5e1b397033c07f6d5e6b56792fa3f0e7a7babceeba28e3df4fe4236bbdcedf9e",
    }

    def source_of(name):
        source = packages[name].source_package()
        return source.name, str(source.version)

    assert source_of("anna") == ("anna", "1.91")
    # binNMU with a different source version
    assert source_of("busybox-udeb") == ("busybox", "1:1.35.0-4")
    assert source_of("di-utils-shell") == ("debian-installer-utils", "1.146")


def test_apt_missing_installer_index():
    repos = Repository.from_apt_cache("tests/root/apt-sources/var/lib/apt/lists")
    local_repo = next(filter(lambda r: r.origin == "Local", repos))
    binpkgs = list(local_repo.binpackages())
    assert sorted((p.name, str(p.version), p.architecture) for p in binpkgs) == [
        ("binutils-arm-none-eabi", "2.40-2+18+b1", "amd64"),
        ("binutils-bpf", "2.40-2+1", "amd64"),
    ]
    assert {p.distro for p in binpkgs} == {"stable"}


def _generate_installer_sbom(outdir, sbom_generator, sbom_type):
    dbom = sbom_generator("tests/root/apt-sources", sbom_types=[sbom_type])
    with open("tests/data/pkgs-installer-stream", "r") as stream:
        dbom.generate(str(outdir / "sbom"), validate=True, pkgs_stream=stream)
    with open(outdir / f"sbom.{sbom_type}.json") as file:
        return json.loads(file.read())


def test_apt_installer_pkgs_cdx(tmp_path, sbom_generator):
    _cyclonedx = pytest.importorskip("cyclonedx")

    cdx_json = _generate_installer_sbom(tmp_path, sbom_generator, SBOMType.CycloneDX)
    anna = "pkg:deb/debian/anna@1.91?arch=amd64&distro=bookworm"
    anna_src = "pkg:deb/debian/anna@1.91?arch=source&distro=bookworm"
    busybox = "pkg:deb/debian/busybox-udeb@1:1.35.0-4%2Bb5?arch=amd64&distro=bookworm"
    busybox_src = "pkg:deb/debian/busybox@1:1.35.0-4?arch=source&distro=bookworm"
    di_utils_shell = "pkg:deb/debian/di-utils-shell@1.146?arch=all&distro=bookworm"
    di_utils_src = "pkg:deb/debian/debian-installer-utils@1.146?arch=source&distro=bookworm"
    libc = "pkg:deb/debian/libc6-udeb@2.36-9%2Bdeb12u13?arch=amd64&distro=bookworm"
    glibc_src = "pkg:deb/debian/glibc@2.36-9%2Bdeb12u13?arch=source&distro=bookworm"

    components = {c["bom-ref"]: c for c in cdx_json["components"]}
    assert sorted(components) == sorted(
        [anna, anna_src, busybox, busybox_src, di_utils_shell, di_utils_src, libc, glibc_src]
    )
    assert all(c["purl"] == ref for ref, c in components.items())
    assert components[anna]["supplier"] == {
        "name": "Debian Install System Team",
        "contact": [{"email": "debian-boot@lists.debian.org"}],
    }
    assert {(h["alg"], h["content"]) for h in components[anna]["hashes"]} == {
        ("MD5", "3d5907a943fdb1d5cfa589375fb2f78b"),
        ("SHA-256", "5e1b397033c07f6d5e6b56792fa3f0e7a7babceeba28e3df4fe4236bbdcedf9e"),
    }
    assert (
        components[anna]["description"]
        == "anna's not nearly apt, but for the Debian installer, it will do"
    )
    assert components[busybox_src]["version"] == "1:1.35.0-4"
    assert {(h["alg"], h["content"]) for h in components[busybox_src]["hashes"]} == {
        ("MD5", "68c7a73fb1b1701acee4704d2cddee1d"),
        ("SHA-256", "3a867bd80e41345808a2a29b5df5b110b51b4dde956e54b44821a953fb5ebb4f"),
    }
    assert {(r["type"], r["url"]) for r in components[busybox_src]["externalReferences"]} == {
        ("vcs", "https://salsa.debian.org/installer-team/busybox.git"),
        ("website", "http://www.busybox.net"),
    }

    dependencies = {d["ref"]: set(d.get("dependsOn", [])) for d in cdx_json["dependencies"]}
    assert dependencies[anna] == {anna_src, libc}
    assert dependencies[busybox] == {busybox_src, libc}
    assert dependencies[di_utils_shell] == {di_utils_src}
    assert dependencies[libc] == {glibc_src}


def test_apt_installer_pkgs_spdx(tmp_path, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")

    spdx_json = _generate_installer_sbom(tmp_path, sbom_generator, SBOMType.SPDX)
    packages = {p["SPDXID"]: p for p in spdx_json["packages"]}
    assert sorted(packages) == [
        "SPDXRef-anna-1.91-srcpkg",
        "SPDXRef-anna-amd64",
        "SPDXRef-busybox-1.1.35.0-4-srcpkg",
        "SPDXRef-busybox-udeb-amd64",
        "SPDXRef-debian-installer-utils-1.146-srcpkg",
        "SPDXRef-di-utils-shell-all",
        "SPDXRef-glibc-2.36-9.deb12u13-srcpkg",
        "SPDXRef-libc6-udeb-amd64",
        "SPDXRef-pytest-distro",
    ]
    anna = packages["SPDXRef-anna-amd64"]
    assert anna["versionInfo"] == "1.91"
    assert (
        anna["supplier"]
        == "Organization: Debian Install System Team (debian-boot@lists.debian.org)"
    )
    assert {(c["algorithm"], c["checksumValue"]) for c in anna["checksums"]} == {
        ("MD5", "3d5907a943fdb1d5cfa589375fb2f78b"),
        ("SHA256", "5e1b397033c07f6d5e6b56792fa3f0e7a7babceeba28e3df4fe4236bbdcedf9e"),
    }
    assert anna["summary"] == "anna's not nearly apt, but for the Debian installer, it will do"
    assert [r["referenceLocator"] for r in anna["externalRefs"]] == [
        "pkg:deb/debian/anna@1.91?arch=amd64&distro=bookworm"
    ]
    busybox_src = packages["SPDXRef-busybox-1.1.35.0-4-srcpkg"]
    assert busybox_src["versionInfo"] == "1:1.35.0-4"
    assert {(c["algorithm"], c["checksumValue"]) for c in busybox_src["checksums"]} == {
        ("MD5", "68c7a73fb1b1701acee4704d2cddee1d"),
        ("SHA256", "3a867bd80e41345808a2a29b5df5b110b51b4dde956e54b44821a953fb5ebb4f"),
    }

    relationships = {
        (r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"])
        for r in spdx_json["relationships"]
        if r["relationshipType"] in ["DEPENDS_ON", "GENERATES"]
    }
    assert relationships == {
        ("SPDXRef-anna-amd64", "DEPENDS_ON", "SPDXRef-libc6-udeb-amd64"),
        ("SPDXRef-busybox-udeb-amd64", "DEPENDS_ON", "SPDXRef-libc6-udeb-amd64"),
        ("SPDXRef-anna-1.91-srcpkg", "GENERATES", "SPDXRef-anna-amd64"),
        ("SPDXRef-busybox-1.1.35.0-4-srcpkg", "GENERATES", "SPDXRef-busybox-udeb-amd64"),
        ("SPDXRef-debian-installer-utils-1.146-srcpkg", "GENERATES", "SPDXRef-di-utils-shell-all"),
        ("SPDXRef-glibc-2.36-9.deb12u13-srcpkg", "GENERATES", "SPDXRef-libc6-udeb-amd64"),
    }


def test_apt_auto_installed_arch_all(tmpdir, sbom_generator):
    """check correct detection of auto-installed arch all package"""
    _spdx_tools = pytest.importorskip("spdx_tools")

    outdir = Path(tmpdir)
    dbom = sbom_generator("tests/root/apt-sources", sbom_types=[SBOMType.SPDX])
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())

    relationships = spdx_json["relationships"]
    assert {
        "spdxElementId": "SPDXRef-python3-pkg-resources-all",
        "relatedSpdxElement": "SPDXRef-pytest-distro",
        "relationshipType": "PACKAGE_OF",
    } not in relationships
    assert {
        "spdxElementId": "SPDXRef-binutils-bpf-amd64",
        "relatedSpdxElement": "SPDXRef-pytest-distro",
        "relationshipType": "PACKAGE_OF",
    } in relationships


def test_residual_config_packages(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/apt-sources")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        assert "openssh-server" not in [p["name"] for p in packages]
        # source package for openssh-server
        assert "openssh" not in [p["name"] for p in packages]
    with open(outdir / "sbom.cdx.json") as file:
        spdx_json = json.loads(file.read())
        components = spdx_json["components"]
        assert "openssh-server" not in [c["name"] for c in components]
        # source package for openssh-server
        assert "openssh" not in [c["name"] for c in components]


def test_illformed_sources():
    srcfile = "tests/root/illformed-sources/source_Sources"
    srcpkgs = list(Repository._parse_sources(srcfile))
    assert any(filter(lambda p: p.name == "argon2", srcpkgs))
    assert any(filter(lambda p: p.name == "at-spi2-core", srcpkgs))

    # parse incomplete packages. Must not raise
    assert len(list(Repository._make_srcpkgs([deb822.Packages()]))) == 0
    assert len(list(Repository._make_binpkgs([deb822.Packages()]))) == 0


def test_apt_sources_are_parsed_as_utf8(c_ctype_locale, monkeypatch):
    monkeypatch.setattr(apt_cache, "HAS_PYTHON_APT", False)

    source_packages = list(Repository._parse_sources("tests/data/utf8-Sources"))

    assert len(source_packages) == 1
    assert source_packages[0].maintainer == "Şule Çiğdem Işıl ÖĞÜTÇÜ <source@example.com>"


def test_apt_packages_are_parsed_as_utf8(c_ctype_locale, monkeypatch):
    monkeypatch.setattr(apt_cache, "HAS_PYTHON_APT", False)

    binary_packages = list(Repository._parse_packages("tests/data/utf8-Packages"))

    assert len(binary_packages) == 1
    assert binary_packages[0].maintainer == "Şule Çiğdem Işıl ÖĞÜTÇÜ <binary@example.com>"


def _assert_generated_license_expression(copyright_file):
    pytest.importorskip("spdx_tools")
    pytest.importorskip("cyclonedx")

    from debsbom.apt.copyright import Copyright
    from debsbom.dpkg.package import SourcePackage
    from debsbom.generate.cdx import cdx_package_repr
    from debsbom.generate.spdx import spdx_package_repr

    expected = "GPL-2.0-only WITH Classpath-exception-2.0 AND MIT"
    package = SourcePackage(
        copyright_file,
        "1.0",
        copyright=Copyright(Path(f"tests/data/{copyright_file}-copyright")),
    )

    spdx_package = spdx_package_repr(package)
    assert str(spdx_package.license_declared) == expected

    cdx_component = cdx_package_repr(package, {})
    assert cdx_component and cdx_component.licenses
    assert next(iter(cdx_component.licenses)).value == expected


def test_license_exception_first_is_combined():
    _assert_generated_license_expression("exception-first")


def test_license_exception_last_is_combined():
    _assert_generated_license_expression("exception-last")


def test_license_generation_does_not_rebuild_spdx_licensing(monkeypatch):
    import license_expression

    get_license_index = license_expression.get_license_index
    index_loads = 0

    def count_index_loads(*args, **kwargs):
        nonlocal index_loads
        index_loads += 1
        return get_license_index(*args, **kwargs)

    monkeypatch.setattr(license_expression, "get_license_index", count_index_loads)
    _assert_generated_license_expression("exception-first")

    assert index_loads <= 1


def test_license_information(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/copyright", with_licenses=True)
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        pkg = None
        packages = spdx_json["packages"]
        for package in packages:
            for ref in package.get("externalRefs") or []:
                if (
                    ref["referenceCategory"] == "PACKAGE_MANAGER"
                    and "arch=source" in ref["referenceLocator"]
                ):
                    pkg = package
                    break
            if pkg:
                break
        assert pkg
        assert (
            pkg["licenseDeclared"] == "BSD-3-Clause AND GPL-2.0-only AND GPL-2.0-or-later AND MIT"
        )
    with open(outdir / "sbom.cdx.json") as file:
        spdx_json = json.loads(file.read())
        apt_component = list(filter(lambda c: "arch=source" in c["purl"], spdx_json["components"]))[
            0
        ]
        lic = apt_component["licenses"][0]
        assert lic["acknowledgement"] == "declared"
        assert lic["expression"] == "BSD-3-Clause AND GPL-2.0-only AND GPL-2.0-or-later AND MIT"


def test_license_exception_information(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/copyright-exception", with_licenses=True)
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)

    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        source_packages = {
            package["name"]: package
            for package in spdx_json["packages"]
            if any(
                "arch=source" in ref["referenceLocator"]
                for ref in package.get("externalRefs") or []
            )
        }
        assert source_packages["exception-supported"]["licenseDeclared"] == (
            "GPL-2.0-only WITH Linux-syscall-note AND "
            "GPL-3.0-or-later WITH Bison-exception-2.2 AND MIT"
        )
        assert source_packages["exception-unresolved"]["licenseDeclared"] == "NOASSERTION"

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        source_components = {
            component["name"]: component
            for component in cdx_json["components"]
            if "arch=source" in component["purl"]
        }
        supported_license = source_components["exception-supported"]["licenses"][0]
        assert supported_license == {
            "acknowledgement": "declared",
            "expression": (
                "GPL-2.0-only WITH Linux-syscall-note AND "
                "GPL-3.0-or-later WITH Bison-exception-2.2 AND MIT"
            ),
        }
        assert not source_components["exception-unresolved"].get("licenses")


def _spdx_source_package(test_root, source_name, tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")

    dbom = sbom_generator(
        test_root,
        with_licenses=True,
        sbom_types=[SBOMType.SPDX],
    )
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)

    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        return next(
            package
            for package in spdx_json["packages"]
            if package["name"] == source_name
            and any(
                "arch=source" in ref["referenceLocator"]
                for ref in package.get("externalRefs") or []
            )
        )


def test_copyright_from_sibling_binary_package(tmpdir, sbom_generator):
    """A broken doc link must not prevent lookup through another sibling."""
    # the dangling symlink is created here, as committing it breaks source tree copies
    test_root = Path(tmpdir) / "copyright-sibling"
    shutil.copytree("tests/root/copyright-sibling", test_root, symlinks=True)
    (test_root / "usr/share/doc/sibling-app").symlink_to("sibling-common")

    source = _spdx_source_package(str(test_root), "sibling", tmpdir, sbom_generator)

    assert source["licenseDeclared"] == "MIT"


def test_copyright_from_linked_doc_directory(tmpdir, sbom_generator):
    """A valid linked doc directory resolves its target's copyright file."""
    source = _spdx_source_package(
        "tests/root/copyright-linked-doc", "sibling", tmpdir, sbom_generator
    )

    assert source["licenseDeclared"] == "MIT"


def test_virtual_package(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/virtual-packages", with_licenses=True)
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]

        found = False
        for relationship in relationships:
            if (
                relationship["spdxElementId"] == "SPDXRef-foo-amd64"
                and relationship["relationshipType"] == "DEPENDS_ON"
            ):
                assert relationship["relatedSpdxElement"] == "SPDXRef-bar-plus-amd64"
                found = True
                break
        assert found

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())

        found = False
        for dependency in cdx_json["dependencies"]:
            if dependency["ref"] == "pkg:deb/debian/foo@1.0?arch=amd64":
                for dep in dependency["dependsOn"]:
                    assert (
                        dep == "pkg:deb/debian/bar-plus@1.0?arch=amd64"
                        or dep == "pkg:deb/debian/foo@1.0?arch=source"
                    )
                found = True
                break
        assert found


def test_pre_depends(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/pre-depends")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]
        assert {
            "spdxElementId": "SPDXRef-test-pre-depends-amd64",
            "relatedSpdxElement": "SPDXRef-pre-depends-amd64",
            "relationshipType": "DEPENDS_ON",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-test-pre-depends-amd64",
            "relatedSpdxElement": "SPDXRef-depends-amd64",
            "relationshipType": "DEPENDS_ON",
        } in relationships

    with open(outdir / "sbom.cdx.json") as file:
        spdx_json = json.loads(file.read())
        dependencies = spdx_json["dependencies"]
        assert {
            "dependsOn": [
                "pkg:deb/debian/depends@1.2.3?arch=amd64",
                "pkg:deb/debian/pre-depends@2.3.4?arch=amd64",
                "pkg:deb/debian/test-pre-depends@1.0.0-1?arch=source",
            ],
            "ref": "pkg:deb/debian/test-pre-depends@1.0.0-1?arch=amd64",
        } in dependencies


def test_distro_supplier(tmpdir, sbom_generator):
    _cyclonedx = pytest.importorskip("cyclonedx")

    # only cyclonedx splits the supplier into multiple fields
    dbom = sbom_generator(
        "tests/root/tree",
        sbom_types=[SBOMType.CycloneDX],
        distro_supplier="Test <test@example.com>",
    )
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())

    distro_supplier = cdx_json["metadata"]["component"]["supplier"]
    assert distro_supplier["name"] == "Test"
    assert any([c["email"] == "test@example.com" for c in distro_supplier["contact"]])


def test_essential_required_installed(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/essential-required")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]
        assert {
            "spdxElementId": "SPDXRef-optional-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-essential-required-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-required-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-required-dependency-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-optional-dependency-amd64",
            "relatedSpdxElement": "SPDXRef-pytest-distro",
            "relationshipType": "PACKAGE_OF",
        } not in relationships

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        dependencies = cdx_json["dependencies"]
        assert {
            "dependsOn": [
                "pkg:deb/debian/essential-required@1.0.0-1?arch=amd64",
                "pkg:deb/debian/optional@1.0.0-1?arch=amd64",
                "pkg:deb/debian/required-dependency@1.0.0-1?arch=amd64",
                "pkg:deb/debian/required@1.0.0-1?arch=amd64",
            ],
            "ref": "CDXRef-pytest-distro",
        } in dependencies


def test_suggested_recommended(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator(
        "tests/root/recommends-suggests", recommends_deps=True, suggests_deps=True
    )
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]
        assert {
            "spdxElementId": "SPDXRef-test-pkg-amd64",
            "relatedSpdxElement": "SPDXRef-recommended-pkg-amd64",
            "relationshipType": "DEPENDS_ON",
            "comment": "recommends",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-test-pkg-amd64",
            "relatedSpdxElement": "SPDXRef-suggested-pkg-amd64",
            "relationshipType": "DEPENDS_ON",
            "comment": "suggests",
        } in relationships

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        dependencies = cdx_json["dependencies"]
        assert {
            "dependsOn": [
                "pkg:deb/debian/recommended-pkg@1.0.0-1?arch=amd64",
                "pkg:deb/debian/suggested-pkg@1.0.0-1?arch=amd64",
                "pkg:deb/debian/test-pkg@1.0.0-1?arch=source",
            ],
            "ref": "pkg:deb/debian/test-pkg@1.0.0-1?arch=amd64",
        } in dependencies


def test_built_using(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/built-using")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        relationships = spdx_json["relationships"]
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rust-ahash-0.8.11-9-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "built-using",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rustc-1.85.0.dfsg3-1-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "built-using",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rust-adler-1.0.2-2-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "static-built-using",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rust-ahash-0.8.11-9-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "static-built-using",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rust-aho-corasick-1.1.3-1-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "static-built-using",
        } in relationships
        assert {
            "spdxElementId": "SPDXRef-debcargo-amd64",
            "relatedSpdxElement": "SPDXRef-rustc-1.85.0.dfsg3-1-srcpkg",
            "relationshipType": "GENERATED_FROM",
            "comment": "static-built-using",
        } in relationships

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        dependencies = cdx_json["dependencies"]
        assert {
            "dependsOn": [
                "pkg:deb/debian/rust-adler@1.0.2-2?arch=source",
                "pkg:deb/debian/rust-ahash@0.8.11-9?arch=source",
                "pkg:deb/debian/rust-aho-corasick@1.1.3-1?arch=source",
                "pkg:deb/debian/rust-debcargo@2.7.8-4?arch=source",
                "pkg:deb/debian/rustc@1.85.0%2Bdfsg3-1?arch=source",
            ],
            "ref": "pkg:deb/debian/debcargo@2.7.8-4?arch=amd64",
        } in dependencies


def test_apt_codename(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/distro-codename")
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        for package in packages:
            if package["name"] == "pytest-distro":
                continue
            seen = False
            for ref in package["externalRefs"]:
                if ref["referenceType"] == "purl":
                    seen = True
                    assert "distro=codename-stable" in ref["referenceLocator"]
                    break
            assert seen
    with open(outdir / "sbom.cdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["components"]
        for pkg in packages:
            # only the debsbom packages are referenced in the apt cache
            assert "distro=codename-stable" in pkg["purl"]


def test_artifact_root_component(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")
    _cyclonedx = pytest.importorskip("cyclonedx")
    _component_evidence = pytest.importorskip("cyclonedx.model.component_evidence")

    dbom = sbom_generator("tests/root/tree", artifact=Path("tests/data/artifact.txt"))
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]

        seen = False
        for package in packages:
            if package["name"] == "pytest-distro":
                seen = True
                assert package["packageFileName"] == "artifact.txt"
                assert {
                    "referenceCategory": "PERSISTENT_ID",
                    "referenceLocator": "gitoid:blob:sha256:cb16a7604bae14bc2d888df559984c2c60920a65c8f4645a7583aa0f1dee8341",
                    "referenceType": "gitoid",
                } in package["externalRefs"]
                assert {
                    "referenceCategory": "PERSISTENT_ID",
                    "referenceLocator": "swh:1:cnt:4431b185ad78f191f7002a1756538aaa4fe12908",
                    "referenceType": "swh",
                } in package["externalRefs"]
                assert {
                    "algorithm": "SHA512",
                    "checksumValue": "c16544b5273c7695bc6b594d45b873cda8ce2fc6231248ace1d691c50c5e70821d5dab9188a5f64e098dd35ac22be56d62b3afde09b33a1b0aa1148750a4de9e",
                } in package["checksums"]
                assert {
                    "algorithm": "SHA256",
                    "checksumValue": "0f2366abf85f1171b7247149f72a23fbec3cc35aed75fd25fa32da4d5ecadc9c",
                } in package["checksums"]
                assert {
                    "algorithm": "SHA1",
                    "checksumValue": "31139c0ca48509411007972344567f33b980f552",
                } in package["checksums"]
                assert {
                    "algorithm": "MD5",
                    "checksumValue": "74c825e774f0c103992f423632f3fe7b",
                } in package["checksums"]
                break
        assert seen

    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        root_component = cdx_json["metadata"]["component"]
        assert root_component["evidence"]["occurrences"] == [{"location": "artifact.txt"}]
        assert root_component["omniborId"] == [
            "gitoid:blob:sha256:cb16a7604bae14bc2d888df559984c2c60920a65c8f4645a7583aa0f1dee8341"
        ]
        assert root_component["swhid"] == ["swh:1:cnt:4431b185ad78f191f7002a1756538aaa4fe12908"]
        assert {
            "alg": "SHA-512",
            "content": "c16544b5273c7695bc6b594d45b873cda8ce2fc6231248ace1d691c50c5e70821d5dab9188a5f64e098dd35ac22be56d62b3afde09b33a1b0aa1148750a4de9e",
        } in root_component["hashes"]
        assert {
            "alg": "SHA-256",
            "content": "0f2366abf85f1171b7247149f72a23fbec3cc35aed75fd25fa32da4d5ecadc9c",
        } in root_component["hashes"]
        assert {
            "alg": "SHA-1",
            "content": "31139c0ca48509411007972344567f33b980f552",
        } in root_component["hashes"]
        assert {
            "alg": "MD5",
            "content": "74c825e774f0c103992f423632f3fe7b",
        } in root_component["hashes"]


def test_apt_archive_spdx(tmpdir, sbom_generator):
    _spdx_tools = pytest.importorskip("spdx_tools")

    dbom = sbom_generator("tests/root/apt-archive", sbom_types=[SBOMType.SPDX])
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.spdx.json") as file:
        spdx_json = json.loads(file.read())
        packages = spdx_json["packages"]
        for package in packages:
            external_refs = package.get("externalRefs") or []
            if len(external_refs) == 0:
                # root package
                continue
            source_pkg = False
            for ref in external_refs:
                if ref["referenceType"] == "purl":
                    if "arch=source" in ref["referenceLocator"]:
                        source_pkg = True
                        break
            if source_pkg:
                continue
            ref_types = list(map(lambda ref: ref["referenceType"], external_refs))
            assert "gitoid" in ref_types
            assert "swh" in ref_types
            assert len(package["checksums"]) > 0


def test_apt_archive_cdx(tmpdir, sbom_generator):
    _cyclonedx = pytest.importorskip("cyclonedx")

    dbom = sbom_generator("tests/root/apt-archive", sbom_types=[SBOMType.CycloneDX])
    outdir = Path(tmpdir)
    dbom.generate(str(outdir / "sbom"), validate=True)
    with open(outdir / "sbom.cdx.json") as file:
        cdx_json = json.loads(file.read())
        components = cdx_json["components"]
        for component in components:
            if "arch=source" not in component["purl"]:
                assert len(component["hashes"]) > 0
                assert component.get("omniborId")
                assert component.get("swhid")


def _test_bsi_tr_031893_manufacturer(node):
    assert "manufacturer" in node
    m = node["manufacturer"]
    if "url" in m:
        u = urlparse(m["url"])
        assert u.netloc != ""
    else:
        assert "contact" in m
        for c in m["contact"]:
            if "email" in c:
                assert ("", "") != parseaddr(c["email"])
                break
        else:
            assert False, "No Email found for any contact"


def _test_bsi_tr_031893_hashes(hashes):
    assert len(hashes) > 0
    for h in hashes:
        assert "alg" in h
        assert isinstance(h["alg"], str)
        assert "content" in h
        assert isinstance(h["content"], str)


def test_bsi_tr_031893(tmpdir, sbom_generator):
    # to ease manual validation that all BSI requirements are checked,
    # the rows of the tables of Section 8.2 are handled sequentially
    _cyclonedx = pytest.importorskip("cyclonedx")

    outdir = Path(tmpdir)
    test_no = 0

    licences_tested = False
    external_refs_tested = False

    with os.scandir("tests/root") as it:
        for entry in it:
            if not entry.is_dir() or entry.name in [
                "illformed-sources",
                "utf8-apt-lists",
            ]:
                continue

            dbom = sbom_generator(
                entry.path,
                sbom_types=[SBOMType.CycloneDX],
                distro_supplier=(
                    "J. Random Hacker <j.random.hacker@example.com>"
                    if test_no % 2 == 0
                    else "Example Company <https://www.example.com>"
                ),
                with_licenses=True,
                bsi_tr_031893=True,
            )
            test_no += 1
            dbom.generate(str(outdir / "sbom"), validate=True)
            with open(outdir / "sbom.cdx.json") as file:
                cdx_json = json.loads(file.read())
            components = cdx_json["components"]
            dependencies = cdx_json["dependencies"]

            # pg. 22, Table 8: Mapping of required data fields for the SBOM itself
            assert "metadata" in cdx_json
            assert "component" in cdx_json["metadata"]

            # pg 22, Table 8, Creator of the SBOM
            _test_bsi_tr_031893_manufacturer(cdx_json["metadata"]["component"])

            # pg 22, Table 8, Timestamp
            assert "timestamp" in cdx_json["metadata"]
            # note: RFC 3339 is actually required here, but has a large overlap
            # with ISO8601
            assert datetime.fromisoformat(cdx_json["metadata"]["timestamp"]) is not None

            dependency_dict = {d["ref"]: d.get("dependsOn", []) for d in dependencies}

            # pg. 23, Table 9: Mapping of required data fields for each component
            assert len(components) > 0
            for c in components:

                prop = {p["name"]: p.get("value", None) for p in c["properties"]}

                if entry.name in [
                    "apt-sources",
                    "arch-detect",
                    "essential-required",
                    "homepage-lowercase",
                    "recommends-suggests",
                    "tree",
                    "utf8-apt-lists",
                ]:

                    # pg. 23, Table 9, Component creator
                    _test_bsi_tr_031893_manufacturer(c)

                # pg. 23, Table 9, Component name
                assert isinstance(c["name"], str)
                assert len(c["name"]) > 0

                # pg. 24, Table 9, Component version
                assert isinstance(c["version"], str)
                assert len(c["version"]) > 0

                # pg. 24, Table 9, Filename of the component
                purl_d = PackageURL.from_string(c["purl"]).to_dict()
                purl_arch = purl_d["qualifiers"]["arch"]
                assert "bsi:component:filename" in prop
                version_wo_epoch = purl_d["version"]
                if (epoch := version_wo_epoch.find(":")) > -1:
                    version_wo_epoch = version_wo_epoch[epoch + 1 :]
                assert prop["bsi:component:filename"] == (
                    purl_d["name"]
                    + "_"
                    + version_wo_epoch
                    + (".dsc" if purl_arch == "source" else "_" + purl_arch + ".deb")
                )

                # pg. 25, Table 9, Dependencies on other components
                # Note compositions are missing, because of limitations of CycloneDX
                assert c["bom-ref"] in dependency_dict

                if entry.name in [
                    "copyright",
                ]:

                    if "licenses" in c:
                        for l in c["licenses"]:
                            licences_tested = True

                            # pg. 26, Table 9, Distribution licenses
                            # see also pg. 31, Table 11, Original licenses
                            assert "expression" in l
                            assert isinstance(l["expression"], str)
                            # Note: BSI would like "acknowledgement" to be "concluded", but Debsbom
                            # can only set this to "declared". An explicit license clearing step
                            # is needed before this can be set to "concluded".
                            assert "acknowledgement" in l
                            acknowledgement = l["acknowledgement"]
                            assert isinstance(acknowledgement, str)
                            assert acknowledgement == "concluded" or acknowledgement == "declared"

                if entry.name in [
                    "apt-archive",
                ]:

                    # pg. 26, Table 9, Hash value of the deployable component
                    assert "externalReferences" in c
                    for er in c["externalReferences"]:
                        assert "type" in er
                        if er["type"] == "distribution":
                            if purl_arch == "source":
                                # test data does not contain .dsc
                                break
                            external_refs_tested = True
                            _test_bsi_tr_031893_hashes(er["hashes"])
                            break
                    else:
                        assert False, 'no "distribution" external reference found'

                # pg. 27, Table 9, Executable property
                assert "bsi:component:executable" in prop
                assert prop["bsi:component:executable"] == "non-executable"

                # pg. 27, Table 9, Archive property
                assert "bsi:component:archive" in prop
                assert prop["bsi:component:archive"] == "archive"

                # pg. 28, Table 9, Structured property
                assert "bsi:component:structured" in prop
                assert prop["bsi:component:structured"] == "structured"

            # pg. 29, Table 10: Mapping of additional data fields for the SBOM itself
            # pg. 29, Table 10, SBOM-URI
            assert "serialNumber" in cdx_json
            assert (
                re.search(
                    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                    cdx_json["serialNumber"],
                )
                is not None
            )

            # pg. 29, Table 11: Mapping of additional data fields for each component
            for c in components:
                purl_d = PackageURL.from_string(c["purl"]).to_dict()
                prop = {p["name"]: p.get("value", None) for p in c["properties"]}

                assert "externalReferences" in c
                if purl_d["qualifiers"]["arch"] != "source":
                    # pg. 29, Table 11, Source code URI
                    for er in c["externalReferences"]:
                        assert "type" in er
                        if er["type"] == "source-distribution":
                            assert "url" in er
                            assert urlparse(er["url"])[0] != ""
                            assert er["url"] != c["purl"]
                            break
                    else:
                        assert False, 'Exernal reference "source-distribution" not found'
                # pg. 30, Table 11, URI of the deployable form of the component
                for er in c["externalReferences"]:
                    assert "type" in er
                    if er["type"] == "distribution":
                        assert "url" in er
                        assert urlparse(er["url"])[0] != ""
                        break
                else:
                    assert False, 'Exernal reference "distribution" not found'

                # pg. 30, Table 11, Other unique identifiers
                assert (
                    "cpe" in c
                    and c["cpe"].startswith("cpe:/")
                    or "swid" in c
                    and "tagId" in c["swid"]
                    and isinstance(c["swid"]["tagid"], str)
                    or "purl" in c
                    and isinstance(c["purl"], str)
                )

                # pg. 31, Table 11, Original licenses
                # see above, pg 26, Table 9, Distribution licenses

                # pg. 31, Table 12: Mapping of optional data fields for each component
                # pg. 31, Table 12, Effective License
                if "bsi:component:effectiveLicense" in prop:
                    assert isinstance(prop["bsi:component:effectiveLicense"], "str")

                for er in c["externalReferences"]:
                    assert "type" in er
                    match er["type"]:

                        # pg. 32, Table 12, Hash value of the source code of the component
                        case "source-distribution" if "hashes" in er:
                            _test_bsi_tr_031893_hashes(er["hashes"])

                        # pg. 32, Table 12, URL of the security.txt
                        case "rfc-9116":
                            assert "url" in er
                            assert urlparse(er["url"])[0] != ""

                        # pg. 33, Table 12, References to another BOM
                        case "bom":
                            assert "url" in er
                            assert urlparse(er["url"])[0] != ""

    assert licences_tested, "Table 9, Distribution licenses was not tested"
    assert external_refs_tested, "Table 9, Hash value of the deployable component was not tested"
