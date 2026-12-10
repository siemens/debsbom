# Copyright (C) 2026 Siemens
#
# SPDX-License-Identifier: MIT

"""
Client for the package indexes of a remote APT repository, like a Debian mirror or a
repository created by tools such as reprepro.

The indexes (``Sources`` and ``Packages``) are retrieved on demand, parsed once per run
and looked up by package identity. The metadata used to locate a package is validated
(identity, paths, sizes, checksums and their consistency), but it is **not
authenticated**: signatures of the repository are not verified. The ``Release`` file is
only used to discover which indexes list ``Architecture: all`` packages.
"""

from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass
import logging
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import tempfile
from typing import TypeVar
from urllib.parse import quote, urlsplit, urlunsplit

from debian.deb822 import TagSectionWrapper
import requests
import urllib3

from .. import HAS_PYTHON_APT
from .cache import read_tagfile_text
from ..download.download import redirect_guard
from ..util.checksum import (
    ChecksumAlgo,
    checksums_from_package,
    deb882_table,
)
from ..util.compression import Compression

if HAS_PYTHON_APT:
    import apt_pkg

logger = logging.getLogger(__name__)

#: Connect and read timeouts (in seconds) of metadata requests. The read timeout limits
#: the time between received data, not the total duration of a request.
METADATA_TIMEOUT_SECONDS = (10, 60)

#: Variants of an index, in order of preference
_INDEX_VARIANTS = (Compression.XZ, Compression.GZIP, Compression.NONE)
#: A single path segment or file name in repository metadata and configuration
_SEGMENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]*")
_ARCH_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
_TOKEN_RE = re.compile(r"\S+")
_SIZE_RE = re.compile(r"[0-9]{1,20}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
#: The archive root, relative to itself
_ROOT = PurePosixPath()


class RepositoryError(Exception):
    """Base class of all errors of a remote repository."""


class RepositoryAccessError(RepositoryError):
    """The repository could not be accessed: transport, authentication or server error."""


class RepositoryMetadataError(RepositoryError):
    """The repository metadata is malformed or unsafe."""


class RepositoryConfigurationError(RepositoryError, ValueError):
    """The configuration is invalid or insufficient to locate the requested indexes."""


@dataclass(frozen=True)
class RepositoryFile:
    """A file listed in the repository metadata."""

    #: Normalized path relative to the archive root (a plain file name in a manifest)
    path: PurePosixPath
    size: int
    #: Validated checksums with lowercase digests
    checksums: dict[ChecksumAlgo, str]

    @property
    def name(self) -> str:
        return self.path.name


@dataclass(frozen=True)
class BinaryRecord:
    """A binary package listed in a ``Packages`` index."""

    name: str
    version: str
    architecture: str
    file: RepositoryFile
    #: URL of the index listing the package
    index: str


@dataclass(frozen=True)
class SourceRecord:
    """A source package listed in a ``Sources`` index."""

    name: str
    version: str
    #: All files of the source package, including the .dsc file
    files: tuple[RepositoryFile, ...]
    #: URL of the index listing the package
    index: str

    @property
    def dsc(self) -> RepositoryFile:
        return next(f for f in self.files if f.name.endswith(".dsc"))


@dataclass(frozen=True)
class ReleaseInfo:
    """
    Information of a ``Release`` file. It is only used to discover indexes, as its
    signature is not verified.
    """

    architectures: tuple[str, ...]
    no_support_for_architecture_all: tuple[str, ...]

    @property
    def native_architectures(self) -> tuple[str, ...]:
        return tuple(a for a in self.architectures if a not in ("all", "source"))

    @property
    def has_all_packages_index(self) -> bool:
        """
        True, if ``Architecture: all`` packages are listed in a separate ``binary-all``
        index instead of the architecture-specific ones.
        """
        if self.architectures and "all" not in self.architectures:
            return False
        return "Packages" not in self.no_support_for_architecture_all


def _check_no_substitution(value: str, what: str) -> None:
    if "$(" in value:
        raise RepositoryConfigurationError(
            f"{what} {value!r}: substitution variables like $(ARCH) are not supported"
        )


def _check_segments(value: str, what: str) -> str:
    """Validate a suite or component name of the configuration."""
    _check_no_substitution(value, what)
    if not all(_SEGMENT_RE.fullmatch(s) for s in value.split("/")):
        raise RepositoryConfigurationError(f"invalid {what} {value!r}")
    return value


def _normalize(value: str) -> PurePosixPath | None:
    """
    Lexically resolve the ``..`` segments of a relative path. Returns None if the
    path is absolute, leaves its base or has an unsafe segment.
    """
    path = PurePosixPath(value)
    if path.is_absolute():
        return None
    parts: list[str] = []
    for part in path.parts:
        if part == "..":
            if not parts:
                return None
            parts.pop()
        elif _SEGMENT_RE.fullmatch(part):
            parts.append(part)
        else:
            return None
    return PurePosixPath(*parts)


def _relative_path(value: str, what: str, directory: bool = False) -> PurePosixPath:
    """
    Validate a path from repository metadata, which is relative to the archive root, and
    return it normalized. The archive root itself is only valid for a directory.
    """
    path = _normalize(value)
    if path is None or (path == _ROOT and not directory):
        raise RepositoryMetadataError(f"unsafe path {value!r} in {what}")
    return path


def _exact_path(suite: str) -> PurePosixPath:
    """
    Normalize the exact path of a suite ending with '/'. The archive root, like ``./``,
    becomes ``PurePosixPath('.')``, so that joining it with ``Packages`` gives ``Packages``.
    """
    _check_no_substitution(suite, "exact path")
    path = _normalize(suite[:-1])
    if path is None:
        raise RepositoryConfigurationError(f"invalid exact path {suite!r}")
    return path


def _root_url(url: str) -> str:
    """Validate and normalize the configured URL of the archive root."""
    if not url or "\\" in url or any(c.isspace() or not c.isprintable() for c in url):
        raise RepositoryConfigurationError(f"invalid repository URL {url!r}")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as e:
        raise RepositoryConfigurationError(f"invalid repository URL {url!r}: {e}") from e
    if parts.query or parts.fragment:
        raise RepositoryConfigurationError(
            f"repository URL {url!r} must not contain a query or fragment"
        )
    if parts.username is not None:
        raise RepositoryConfigurationError("repository URL must not contain credentials")
    if parts.scheme in ("http", "https"):
        if not parts.hostname:
            raise RepositoryConfigurationError(f"repository URL {url!r} has no host")
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        netloc = host if port is None else f"{host}:{port}"
    elif parts.scheme == "file":
        if parts.netloc.lower() not in ("", "localhost") or not parts.path.startswith("/"):
            raise RepositoryConfigurationError(
                f"repository URL {url!r} is not an absolute local file URL"
            )
        netloc = ""
    else:
        raise RepositoryConfigurationError(f"repository URL {url!r} must use http, https or file")
    # remove empty and dot segments, '..' does not leave the root. Leading slashes are
    # collapsed first, as normpath keeps two of them.
    path = posixpath.normpath("/" + parts.path.lstrip("/")).rstrip("/")
    return urlunsplit((parts.scheme, netloc, path, "", ""))


def _size(value: str, what: str) -> int:
    if not _SIZE_RE.fullmatch(value):
        raise RepositoryMetadataError(f"invalid size {value!r} in {what}")
    return int(value)


def _digest(value: str, algo: ChecksumAlgo, what: str) -> str:
    if len(value) != algo.digest_length() or not _HEX_RE.fullmatch(value):
        raise RepositoryMetadataError(f"invalid {algo} checksum {value!r} in {what}")
    return value.lower()


def parse_manifest(paragraph: Mapping[str, str], what: str) -> list[RepositoryFile]:
    """
    Parse and validate the file lists (``Files`` and ``Checksums-*``) of a ``Sources``
    paragraph or of a .dsc file, with lowercase field names, see
    :py:func:`parse_signed_paragraph`. The paths of the returned files are plain file names.

    Each list must be a multiline field and name a file at most once, with a valid checksum
    and a size consistent with the other lists. If ``Files`` is present, the other lists
    must not add files. Otherwise, the files of all supported lists are combined.
    """
    files: dict[str, RepositoryFile] = {}
    has_files = "files" in paragraph
    for algo, field, _ in deb882_table:
        entries = paragraph.get(field.lower())
        if entries is None:
            continue
        where = f"{field} of {what}"
        if "\n" not in entries:
            raise RepositoryMetadataError(f"invalid {where}")
        for line in filter(None, entries.splitlines()):
            parts = line.split(maxsplit=2)
            if len(parts) != 3:
                raise RepositoryMetadataError(f"invalid {field} entry in {what}")
            digest, listed_size, name = parts
            if not _SEGMENT_RE.fullmatch(name):
                raise RepositoryMetadataError(f"unsafe file name {name!r} in {where}")
            file = files.get(name)
            if file is not None and algo in file.checksums:
                raise RepositoryMetadataError(f"{where} lists {name!r} twice")
            size = _size(listed_size, where)
            if file is None:
                if has_files and field != "Files":
                    raise RepositoryMetadataError(
                        f"{where} lists {name!r}, which is not listed in Files"
                    )
                file = files[name] = RepositoryFile(PurePosixPath(name), size, {})
            elif file.size != size:
                raise RepositoryMetadataError(f"conflicting sizes of {name!r} in {what}")
            file.checksums[algo] = _digest(digest, algo, what)
    if not files:
        raise RepositoryMetadataError(f"no files listed in {what}")
    return list(files.values())


@dataclass(frozen=True)
class _IndexFields:
    """The fields which are read from the paragraphs of an index."""

    #: Fields which identify a package
    identity: tuple[str, ...]
    #: Fields which are needed to locate the files of a package, with the lowercase names
    #: which the checksum helpers expect
    metadata: tuple[str, ...]

    def __iter__(self) -> Iterator[str]:
        yield from self.identity
        yield from self.metadata


#: The fields of the paragraphs of an index, by index name
_INDEX_FIELDS = {
    "Packages": _IndexFields(
        identity=("Package", "Version", "Architecture"),
        metadata=("filename", "size", *(field for _, _, field in deb882_table)),
    ),
    "Sources": _IndexFields(
        identity=("Package", "Version"),
        metadata=("directory", *(field.lower() for _, field, _ in deb882_table)),
    ),
}
#: The metadata of the paragraphs of an index, by package identity
_IndexRecords = dict[tuple[str, ...], list[dict[str, str]]]


def _index_records(sections: Iterable["apt_pkg.TagSection"], name: str, url: str) -> _IndexRecords:
    """
    Key the paragraphs of an index (``name``) by package identity and keep only their
    metadata, see ``_INDEX_FIELDS``. The metadata is validated when a record is looked up.
    """
    fields = _INDEX_FIELDS[name]
    records: _IndexRecords = {}
    for section in sections:
        # unlike TagSection.get, the wrapper keeps the leading newline of a multiline value
        paragraph = TagSectionWrapper(section)
        values = {field: value for field in fields if (value := paragraph.get(field)) is not None}
        key = tuple(values.pop(field, "") for field in fields.identity)
        if not all(_TOKEN_RE.fullmatch(part) for part in key):
            raise RepositoryMetadataError(
                f"'{url}' lists a package without valid {', '.join(fields.identity)}: {key!r}"
            )
        records.setdefault(key, []).append(values)
    return records


def _parse_index(data: bytes, name: str, fileext: str, url: str) -> _IndexRecords:
    """
    Parse the data of an index into its records, see :py:func:`_index_records`. libapt
    selects the decompression by the extension of the temporary file.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir, name + fileext)
        path.write_bytes(data)
        with closing(read_tagfile_text(path)) as sections:
            try:
                return _index_records(sections, name, url)
            except (apt_pkg.Error, UnicodeDecodeError) as e:
                raise RepositoryMetadataError(f"'{url}' is not a valid index") from e


def parse_signed_paragraph(data: bytes, url: str, kind: str) -> dict[str, str]:
    """
    Parse the first paragraph of a file which may have an OpenPGP signature, like an
    ``InRelease`` or a .dsc file. Like apt, libapt removes the signature without verifying
    it and rejects lines outside of the signed message. The paragraph must be UTF-8. Its
    fields have lowercase names. A multiline value keeps its leading newline, as
    :py:func:`parse_manifest` expects.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        path = Path(tmpdir, "file")
        path.write_bytes(data)
        try:
            with os.fdopen(apt_pkg.open_maybe_clear_signed_file(str(path)), "rb") as f:
                with apt_pkg.TagFile(f, bytes=False) as tagfile:
                    section = next(filter(None, tagfile))
                    paragraph = TagSectionWrapper(section)
                    return {key.lower(): paragraph[key] for key in section.keys()}
        except UnicodeDecodeError as e:
            raise RepositoryMetadataError(f"'{url}' is not valid UTF-8: {e}") from e
        except (apt_pkg.Error, StopIteration) as e:
            raise RepositoryMetadataError(f"'{url}' is not a valid {kind}") from e


_Key = TypeVar("_Key", bound=Hashable)
_Value = TypeVar("_Value")


def _memoized(
    cache: dict[_Key, _Value | RepositoryError], key: _Key, load: Callable[[_Key], _Value]
) -> _Value:
    """Get ``cache[key]``, which is loaded only once (also on errors) by ``load(key)``."""
    if key not in cache:
        try:
            cache[key] = load(key)
        except RepositoryError as e:
            cache[key] = e
    value = cache[key]
    if isinstance(value, RepositoryError):
        raise value
    return value


class RemoteRepository:
    """
    The package indexes of a remote APT repository.

    :param session: session used for all requests
    :param url: archive root (``http``, ``https`` or absolute ``file`` URL)
    :param suites: suites to search, in order. Suites ending with ``/`` are exact paths
        relative to the archive root (flat repositories), e.g. ``./``.
    :param components: components to search in each (normal) suite, in order
    :param architectures: architectures of the indexes which are searched for
        ``Architecture: all`` packages. If not set, they are taken from the
        ``Release`` file of the suite.

    It requires python-apt, which decompresses and parses the indexes and Release files.
    The configuration is validated on construction (raising
    :py:exc:`RepositoryConfigurationError`), no request is made until a package is
    looked up.
    """

    def __init__(
        self,
        session: requests.Session,
        url: str,
        suites: Iterable[str],
        components: Iterable[str] = (),
        architectures: Iterable[str] = (),
    ):
        if not HAS_PYTHON_APT:
            raise RuntimeError("reading an APT repository requires python-apt (python3-apt)")
        self.session = session
        self.url = _root_url(url)
        self.suites = tuple(dict.fromkeys(suites))
        self.components = tuple(dict.fromkeys(components))
        self.architectures = tuple(dict.fromkeys(architectures))
        if not self.suites:
            raise RepositoryConfigurationError("at least one suite is required")
        flat = [s.endswith("/") for s in self.suites]
        if any(flat) and not all(flat):
            raise RepositoryConfigurationError(
                "suites with an exact path (ending with '/') cannot be combined "
                "with normal suites, as they do not use components"
            )
        self.flat = all(flat)
        if self.flat:
            self._paths = tuple(dict.fromkeys(_exact_path(s) for s in self.suites))
            if self.components:
                raise RepositoryConfigurationError(
                    "suites with an exact path (ending with '/') have no components"
                )
            if self.architectures:
                raise RepositoryConfigurationError(
                    "architectures cannot be configured for suites with an exact path, "
                    "their index lists all architectures"
                )
        else:
            self._paths = tuple(_check_segments(s, "suite") for s in self.suites)
            if not self.components:
                raise RepositoryConfigurationError(
                    "at least one component is required for normal suites"
                )
            for c in self.components:
                _check_segments(c, "component")
        for a in self.architectures:
            self._check_architecture(a)
        #: memoized indexes (or their error) by index path
        self._indexes: dict[PurePosixPath, _IndexRecords | RepositoryError] = {}
        #: memoized Release information (or their error) by suite
        self._releases: dict[str, ReleaseInfo | None | RepositoryError] = {}

    @staticmethod
    def _check_architecture(arch: str) -> None:
        _check_no_substitution(arch, "architecture")
        if arch == "any" or arch.startswith("any-") or arch.endswith("-any"):
            raise RepositoryConfigurationError(f"architecture wildcard {arch!r} is not supported")
        if arch == "source" or not _ARCH_RE.fullmatch(arch):
            raise RepositoryConfigurationError(f"invalid architecture {arch!r}")

    def url_for(self, path: PurePosixPath) -> str:
        """URL of a validated path relative to the archive root."""
        # like apt, encode '+' as some servers (e.g. S3) do not decode it properly
        return f"{self.url}/{quote(path.as_posix(), safe='/')}"

    def _get(self, url: str) -> bytes | None:
        """Retrieve ``url``, the HTTP content coding is decoded. Returns None on a 404."""
        # hooks of the request replace the ones of the session
        hooks = {"response": [*self.session.hooks["response"], redirect_guard]}
        try:
            with self.session.get(
                url, stream=True, timeout=METADATA_TIMEOUT_SECONDS, hooks=hooks
            ) as r:
                if r.status_code == requests.codes.not_found:
                    return None
                if r.status_code != requests.codes.ok:
                    raise RepositoryAccessError(
                        f"cannot retrieve '{url}': {r.status_code} {r.reason}"
                    )
                return r.content
        except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as e:
            raise RepositoryAccessError(f"cannot retrieve '{url}': {e}") from e

    def fetch(self, path: PurePosixPath) -> bytes:
        """Retrieve a small file listed in the metadata, like a .dsc file."""
        url = self.url_for(path)
        data = self._get(url)
        if data is None:
            raise RepositoryAccessError(f"'{url}' is listed in the metadata, but not available")
        return data

    def _load_index(self, path: PurePosixPath) -> _IndexRecords:
        for compression in _INDEX_VARIANTS:
            url = self.url_for(path.with_name(path.name + compression.fileext))
            data = self._get(url)
            if data is None:
                continue
            logger.debug(f"Parsing index '{url}'")
            return _parse_index(data, path.name, compression.fileext, url)
        logger.debug(f"Index '{self.url_for(path)}' is not available")
        return {}

    def _index(self, path: PurePosixPath) -> _IndexRecords:
        """Get an index, which is retrieved and parsed only once (also on errors)."""
        return _memoized(self._indexes, path, self._load_index)

    def _load_release(self, suite: str) -> ReleaseInfo | None:
        for name in ("Release", "InRelease"):
            url = self.url_for(PurePosixPath("dists", suite, name))
            data = self._get(url)
            if data is None:
                continue
            # the signature of an InRelease file is removed, but not verified
            release = parse_signed_paragraph(data, url, "Release file")
            info = ReleaseInfo(
                architectures=tuple(release.get("architectures", "").split()),
                no_support_for_architecture_all=tuple(
                    release.get("no-support-for-architecture-all", "").split()
                ),
            )
            if not all(_ARCH_RE.fullmatch(a) for a in info.architectures):
                raise RepositoryMetadataError(f"invalid Architectures in '{url}'")
            logger.debug(f"Using '{url}' (not authenticated) to discover indexes")
            return info
        return None

    def release(self, suite: str) -> ReleaseInfo | None:
        """Release information of a normal suite (or None if there is no Release file)."""
        return _memoized(self._releases, suite, self._load_release)

    def _all_architectures(self, suite: str) -> list[str]:
        """
        Architectures of the indexes which list ``Architecture: all`` packages, like apt:
        a separate ``binary-all`` index is only used if the Release file announces it
        (``all`` in Architectures, unless ``No-Support-for-Architecture-all: Packages``),
        if there is no Release file or if ``all`` is configured explicitly. The native
        indexes are searched as well, as they may also list these packages.
        """
        if "all" in self.architectures:
            return list(self.architectures)
        release = self.release(suite)
        if self.architectures:
            natives = list(self.architectures)
        elif release is not None and release.architectures:
            natives = list(release.native_architectures)
        else:
            raise RepositoryConfigurationError(
                f"cannot determine the indexes of 'Architecture: all' packages in suite "
                f"'{suite}', as there is no Release file listing its architectures: "
                "configure the architectures to search"
            )
        archs = (["all"] if release is None or release.has_all_packages_index else []) + natives
        if not archs:
            raise RepositoryConfigurationError(
                f"the Release file of suite '{suite}' lists no index of 'Architecture: all' packages"
            )
        return archs

    def _source_indexes(self) -> Iterator[PurePosixPath]:
        for path in self._paths:
            if self.flat:
                yield path / "Sources"
                continue
            for component in self.components:
                yield PurePosixPath("dists", path, component, "source", "Sources")

    def _binary_indexes(self, architecture: str) -> Iterator[PurePosixPath]:
        for path in self._paths:
            if self.flat:
                yield path / "Packages"
                continue
            archs = [architecture] if architecture != "all" else self._all_architectures(path)
            for component in self.components:
                for arch in archs:
                    yield PurePosixPath("dists", path, component, f"binary-{arch}", "Packages")

    def find_sources(self, name: str, version: str) -> Iterator[SourceRecord]:
        """
        Find a source package by its exact name and version. The indexes are searched
        in the configured order and only retrieved when needed.
        """
        for path in self._source_indexes():
            for record in self._index(path).get((name, version), []):
                yield self._source_record(name, version, record, self.url_for(path))

    def find_binaries(self, name: str, version: str, architecture: str) -> Iterator[BinaryRecord]:
        """
        Find a binary package by its exact name, version and architecture. The indexes
        are searched in the configured order and only retrieved when needed.
        """
        if not _ARCH_RE.fullmatch(architecture):
            raise RepositoryError(f"invalid architecture {architecture!r} of {name} {version}")
        for path in self._binary_indexes(architecture):
            for record in self._index(path).get((name, version, architecture), []):
                yield self._binary_record(name, version, architecture, record, self.url_for(path))

    @staticmethod
    def _source_record(
        name: str, version: str, record: Mapping[str, str], index: str
    ) -> SourceRecord:
        what = f"source package {name} {version} in '{index}'"
        if "directory" not in record:
            raise RepositoryMetadataError(f"no Directory for {what}")
        directory = _relative_path(record["directory"], f"Directory of {what}", directory=True)
        files = parse_manifest(record, what)
        if sum(f.name.endswith(".dsc") for f in files) != 1:
            raise RepositoryMetadataError(f"{what} does not list exactly one .dsc file")
        return SourceRecord(
            name=name,
            version=version,
            files=tuple(RepositoryFile(directory / f.path, f.size, f.checksums) for f in files),
            index=index,
        )

    @staticmethod
    def _binary_record(
        name: str, version: str, architecture: str, record: Mapping[str, str], index: str
    ) -> BinaryRecord:
        what = f"binary package {name} {version} {architecture} in '{index}'"
        if "filename" not in record or "size" not in record:
            raise RepositoryMetadataError(f"no Filename or Size for {what}")
        checksums = {
            algo: _digest(digest, algo, what)
            for algo, digest in checksums_from_package(record).items()
        }
        if not checksums:
            raise RepositoryMetadataError(f"no supported checksum for {what}")
        return BinaryRecord(
            name=name,
            version=version,
            architecture=architecture,
            file=RepositoryFile(
                path=_relative_path(record["filename"], f"Filename of {what}"),
                size=_size(record["size"], what),
                checksums=checksums,
            ),
            index=index,
        )
