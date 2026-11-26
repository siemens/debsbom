# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from collections import namedtuple
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from debian.deb822 import Dsc, Deb822, Sources, Packages, TagSectionWrapper
from debian.debian_support import Version
import logging
from pathlib import Path

from ..util.compression import (
    CompressionToolMissing,
    find_compressed_file_variants,
    stream_compressed_file,
)
from ..dpkg.package import BinaryPackage, SourcePackage
from .. import HAS_PYTHON_APT

if HAS_PYTHON_APT:
    import apt_pkg

logger = logging.getLogger(__name__)


def read_tagfile_bytes(path: Path) -> Iterator["apt_pkg.TagSection"]:
    """
    Iterate the paragraphs of a deb822 file, like an index, with libapt. libapt selects the
    decompression by the file name. Empty paragraphs are skipped. The values are bytes,
    which the caller decodes. Requires python-apt.
    """
    # libapt reads file objects as gzip, so it gets the file name
    with apt_pkg.TagFile(str(path), bytes=True) as tagfile:
        # libapt returns blank lines at the start as an empty paragraph
        yield from filter(None, tagfile)


def read_tagfile_text(path: Path) -> Iterator["apt_pkg.TagSection"]:
    """
    Like :py:func:`read_tagfile_bytes`, but libapt decodes the values as UTF-8 and raises a
    :py:exc:`UnicodeDecodeError` for invalid data.
    """
    with apt_pkg.TagFile(str(path), bytes=False) as tagfile:
        yield from filter(None, tagfile)


def read_index(path: Path) -> Iterator[Mapping[str, str]]:
    """
    Iterate the paragraphs of a ``Packages`` or ``Sources`` index. If the index is not
    available uncompressed, its first compressed variant is read. Raises
    :py:exc:`FileNotFoundError` if there is no variant.

    With python-apt, libapt decompresses and parses all variants, see
    :py:func:`read_tagfile_bytes`. Otherwise, python-debian parses the index, and compressed
    variants are decompressed with external tools.
    """
    if path.exists():
        index = path
    else:
        variants = find_compressed_file_variants(path)
        if not variants:
            raise FileNotFoundError(path)
        index = variants[0]
    if HAS_PYTHON_APT:
        # decode the values like python-debian does
        yield from filter(None, map(TagSectionWrapper, read_tagfile_bytes(index)))
    elif index == path:
        with open(path, encoding="utf-8") as f:
            yield from Packages.iter_paragraphs(f, use_apt_pkg=False)
    else:
        yield from Packages.iter_paragraphs(stream_compressed_file(index), use_apt_pkg=False)


@dataclass
class ExtendedStates:
    """
    The apt extended states encode information if a package is manually
    installed or installed via a dependency only. Note, that the PackageFilter
    maps arch=all binary packages to the architecture they are installed for
    (usually that's the distro arch).
    """

    PackageFilter = namedtuple("BinaryPackage", "name arch")

    auto_installed: set[tuple[str, str]]
    distro_archs: set[str]

    def is_manual(self, name: str, arch: str) -> bool:
        """
        True if package is explicitly installed. Architecture unspecific
        packages are mapped to the arch of the package that had it as a dependency.
        As we don't know that when parsing, we simply scan in all architectures.
        """
        if arch == "all":
            return not any([(name, _arch) in self.auto_installed for _arch in self.distro_archs])
        return (name, arch) not in self.auto_installed

    @classmethod
    def from_file(
        cls, file: str | Path, filter_fn: Callable[[PackageFilter], bool] | None = None
    ) -> "ExtendedStates":
        """Factory to create instance from the apt extended states file"""
        auto_installed = set()
        distro_archs = set()
        with open(Path(file), encoding="utf-8") as f:
            for s in Deb822.iter_paragraphs(f, use_apt_pkg=HAS_PYTHON_APT):
                name = s.get("Package")
                arch = s.get("Architecture")
                if s.get("Auto-Installed") != "1":
                    continue
                if (filter_fn is None) or (filter_fn(cls.PackageFilter(name, arch))):
                    auto_installed.add((name, arch))
                    distro_archs.add(arch)

        return cls(auto_installed=auto_installed, distro_archs=distro_archs)


@dataclass
class Repository:
    """Represents a debian repository as cached by apt."""

    release_file: Path
    origin: str | None
    codename: str | None
    architectures: list[str]
    components: list[str] | None = None
    version: Version | None = None
    description: str | None = None

    BinaryPackageFilter = namedtuple("BinaryPackage", "name arch version")
    SourcePackageFilter = namedtuple("SourcePackage", "name version")

    @classmethod
    def from_apt_cache(cls, lists_dir: str | Path) -> Iterable["Repository"]:
        """Create repositories from apt lists directory."""
        for entry in Path(lists_dir).iterdir():
            if entry.name.endswith("Release"):
                with open(entry, encoding="utf-8") as f:
                    repo = Deb822(f)
                origin = repo.get("Origin")
                codename = repo.get("Codename")
                version = repo.get("Version")
                architectures = repo.get("Architectures", "").split()
                components = repo.get("Components")
                description = repo.get("Description")
                logger.info(f"Found apt lists cache repository: {entry}")
                if not len(architectures):
                    logger.error(f"Repository does not specify 'Architectures', ignoring: {entry}")
                    continue
                yield Repository(
                    release_file=entry,
                    origin=origin,
                    codename=codename,
                    version=Version(version) if version else None,
                    architectures=architectures,
                    components=components.split() if components else None,
                    description=description,
                )

    @classmethod
    def _safe_srcpkg_filter(
        cls, p: Mapping[str, str], filter_fn: Callable[[SourcePackageFilter], bool] | None
    ) -> bool:
        try:
            package = p["Package"]
            version = p["Version"]
        except KeyError as e:
            logger.warning(f"skipping invalid source package: {e}")
            return False
        if filter_fn is None:
            return True
        return filter_fn(cls.SourcePackageFilter(package, version))

    @classmethod
    def _safe_binpkg_filter(
        cls, p: Mapping[str, str], filter_fn: Callable[[BinaryPackageFilter], bool] | None
    ) -> bool:
        try:
            package = p["Package"]
            arch = p["Architecture"]
            version = p["Version"]
        except KeyError as e:
            logger.warning(f"skipping invalid binary package: {e}")
            return False
        if filter_fn is None:
            return True
        return filter_fn(cls.BinaryPackageFilter(package, arch, version))

    @classmethod
    def _make_srcpkgs(
        cls,
        sources: Iterable[Mapping[str, str]],
        filter_fn: Callable[[SourcePackageFilter], bool] | None = None,
    ) -> Iterable[SourcePackage]:
        _sources = filter(lambda p: cls._safe_srcpkg_filter(p, filter_fn), sources)
        for source in _sources:
            try:
                yield SourcePackage.from_deb822(Dsc(dict(source)))
            except KeyError as e:
                logger.error("control file in is not valid deb822, skip entry")
                logger.debug(e)

    @classmethod
    def _make_binpkgs(
        cls,
        packages: Iterable[Mapping[str, str]],
        filter_fn: Callable[[BinaryPackageFilter], bool] | None = None,
    ) -> Iterable[BinaryPackage]:
        _pkgs = filter(lambda p: cls._safe_binpkg_filter(p, filter_fn), packages)
        for pkg in _pkgs:
            try:
                yield BinaryPackage.from_deb822(Packages(dict(pkg)))
            except KeyError as e:
                logger.error("control file in is not valid deb822, skip entry")
                logger.debug(e)

    @classmethod
    def _parse_sources(
        cls, sources_file: str, srcpkg_filter: Callable[[SourcePackageFilter], bool] | None = None
    ) -> Iterable["SourcePackage"]:
        try:
            logger.debug(f"Parsing apt cache source packages: {sources_file}")
            sources_raw = read_index(Path(sources_file))
            yield from Repository._make_srcpkgs(sources_raw, srcpkg_filter)
        except CompressionToolMissing as e:
            logger.warning(f'{e}: skipping path "{sources_file}"')
        # libapt raises apt_pkg.Error, a SystemError, for a corrupt index
        except (FileNotFoundError, IndexError, RuntimeError, SystemError):
            logger.debug(f"Missing apt cache sources: {sources_file}")

    @classmethod
    def _parse_packages(
        cls, packages_file: str, binpkg_filter: Callable[[BinaryPackageFilter], bool] | None = None
    ) -> Iterable[BinaryPackage]:
        try:
            logger.debug(f"Parsing apt cache binary packages: {packages_file}")
            packages_raw = read_index(Path(packages_file))
            yield from Repository._make_binpkgs(packages_raw, binpkg_filter)
        except CompressionToolMissing as e:
            logger.warning(f'{e}: skipping path "{packages_file}"')
        # libapt raises apt_pkg.Error, a SystemError, for a corrupt index
        except (FileNotFoundError, IndexError, RuntimeError, SystemError):
            logger.debug(f"Missing apt cache packages: {packages_file}")

    @property
    def repo_base(self):
        return "_".join(str(self.release_file).split("_")[:-1])

    def sources(
        self, filter_fn: Callable[[SourcePackageFilter], bool] | None = None
    ) -> Iterable[SourcePackage]:
        """Get all source packages from this repository."""

        def _add_distro(p: SourcePackage) -> SourcePackage:
            p.distro = self.codename
            return p

        if self.components:
            for component in self.components:
                sources_file = "_".join([self.repo_base, component, "source", "Sources"])
                yield from map(_add_distro, self._parse_sources(sources_file, filter_fn))
        else:
            sources_file = "_".join([self.repo_base, "source", "Sources"])
            return map(_add_distro, self._parse_sources(sources_file, filter_fn))

    def binpackages(
        self,
        filter_fn: Callable[[BinaryPackageFilter], bool] | None = None,
        ext_states: ExtendedStates = ExtendedStates(set(), set()),
    ) -> Iterable[BinaryPackage]:
        """Get all binary packages from this repository"""
        if self.components:
            for component in self.components:
                for arch in self.architectures:
                    # installer packages (udebs) are listed in a separate index
                    for index in [f"binary-{arch}", f"debian-installer_binary-{arch}"]:
                        packages_file = "_".join([self.repo_base, component, index, "Packages"])
                        for p in self._parse_packages(packages_file, filter_fn):
                            p.manually_installed = ext_states.is_manual(p.name, p.architecture)
                            p.distro = self.codename
                            yield p
        else:
            for arch in self.architectures:
                packages_file = "_".join([self.repo_base, f"binary-{arch}", "Packages"])
                for p in self._parse_packages(packages_file, filter_fn):
                    p.manually_installed = ext_states.is_manual(p.name, p.architecture)
                    yield p
