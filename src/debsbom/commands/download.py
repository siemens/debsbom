# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from __future__ import annotations

from importlib.metadata import entry_points, version

from collections import deque
from collections.abc import Collection, Iterable
from io import BytesIO
import logging
from pathlib import Path

from .input import PkgStreamInput, SbomInput, SourceBinaryInput
from ..dpkg.package import Package
from ..resolver.resolver import PackageStreamResolver
from ..util.progress import progress_cb

try:
    # Attempt to import unused zstandard dependency to check their availability.
    # If it is missing, dependent modules are skipped to prevent import errors.
    from zstandard import ZstdCompressor, ZstdDecompressor
    import requests
    from ..snapshot import client as sdlclient
    from ..download.adapters import LocalFileAdapter
    from ..download.download import PackageDownloader, DownloadStatus, DownloadResult
    from ..download.resolver import (
        PackageResolverCache,
        PersistentResolverCache,
        ResolveError,
        Resolver,
    )
except ModuleNotFoundError:
    pass


logger = logging.getLogger(__name__)


def setup_snapshot_resolver(session):
    sdl = sdlclient.SnapshotDataLake(session=session)
    return sdlclient.UpstreamResolver(sdl)


RESOLVERS = {"debian-snapshot": setup_snapshot_resolver}

resolver_endpoints = entry_points(group="debsbom.download.resolver")
for ep in resolver_endpoints:
    setup_fn = ep.load()
    RESOLVERS[ep.name] = setup_fn


class DownloadInput(SbomInput):
    """
    Abstract class for download commands.
    Does not live in the inputs module as the dependency import logic depends on
    it being imported from here.
    """

    @staticmethod
    def human_readable_bytes(size):
        if size < 1024 * 1024:
            return f"{int(size / 1024):d} KiB"
        elif size < 1024 * 1024 * 1024:
            return f"{int(size / 1024 / 1024):d} MiB"
        else:
            return f"{size / 1024 / 1024 / 1024:.2f} GiB"

    @staticmethod
    def _check_for_dsc(p, files):
        """
        all source packages should have a .dsc file. Warn if it is missing
        """
        if p.is_source() and not any(f.filename == p.dscfile() for f in files):
            logger.warning(f"no .dsc file found for {p}")

    @staticmethod
    def _create_default_session() -> requests.Session:
        rs = requests.Session()
        rs.mount("file:///", LocalFileAdapter())
        rs.headers.update({"User-Agent": f"debsbom/{version('debsbom')}"})
        return rs

    @staticmethod
    def _create_default_resolver(args, session, outdir) -> Resolver:
        u_resolver = RESOLVERS[args.resolver](session)
        if type(u_resolver.cache) is PackageResolverCache:
            cachedir = outdir / ".cache"
            cachedir.mkdir(exist_ok=True)
            cache = PersistentResolverCache(cachedir / args.resolver)
            u_resolver.cache = cache
        return u_resolver

    @staticmethod
    def _download_packages(
        downloader: PackageDownloader,
        resolver_cache: Resolver,
        pkgs: Collection[Package],
        progress: bool | None,
        json: bool | None,
    ) -> Iterable[DownloadResult]:
        logger.info("Resolving upstream packages...")
        for idx, pkg in enumerate(pkgs):
            if progress:
                progress_cb(idx, len(pkgs), pkg.name)
            try:
                files = list(resolver_cache._resolve_pkg(pkg))
                DownloadCmd._check_for_dsc(pkg, files)
                downloader.register(files, pkg)
            except ResolveError as e:
                pkg_type = "source" if pkg.is_source() else "binary"
                reason = f": {e}" if str(e) else ""
                logger.warning(f"failed to resolve {pkg_type} package: {pkg}{reason}")
                if json:
                    print(
                        DownloadResult(
                            path=None,
                            status=DownloadStatus.NOT_FOUND,
                            package=pkg,
                            filename=None,
                            source=None,
                        ).json()
                    )

        if not json:
            nfiles, nbytes, cfiles, cbytes = downloader.stat()
            print(
                f"downloading {nfiles} files, {DownloadCmd.human_readable_bytes(nbytes)} "
                f"(cached: {cfiles}, {DownloadCmd.human_readable_bytes(cbytes)})"
            )

        dl_results = downloader.download(progress_cb=progress_cb if progress else None)

        for r in dl_results:
            if json:
                print(r.json())
            logger.debug(f"{r.status}: {r.filename}")
            yield r

    @classmethod
    def parser_add_download_args(cls, parser, input_required: bool = False):
        from ..cli import arg_mark_as_dir

        cls.parser_add_sbom_input_args(parser, required=input_required)
        arg_mark_as_dir(
            parser.add_argument(
                "--outdir", default="downloads", help="directory to store downloaded files"
            )
        )
        parser.add_argument(
            "--resolver",
            choices=RESOLVERS.keys(),
            default="debian-snapshot",
            help="resolver to use to find upstream packages (default: %(default)s)",
        )


class DownloadCmd(DownloadInput, SourceBinaryInput, PkgStreamInput):
    """
    Processes a SBOM and downloads the referenced packages.
    If no SBOM is provided, it reads line separated entries (name version arch)
    from stdin to define what shall be downloaded.
    """

    @classmethod
    def run(cls, args):
        outdir = Path(args.outdir)
        outdir.mkdir(exist_ok=True)
        if cls.has_bomin(args):
            resolvers = cls.get_sbom_resolvers(args)
        else:
            resolvers = [cls.get_pkgstream_resolver()]
        rs = DownloadCmd._create_default_session()
        u_resolver = cls._create_default_resolver(args, rs, outdir)
        downloader = PackageDownloader(args.outdir, session=rs)

        if args.skip_pkgs:
            skip = list(PackageStreamResolver(BytesIO(args.skip_pkgs.encode())))
        else:
            skip = None

        pkgs = []
        for resolver in resolvers:
            pkgs.extend(
                list(
                    filter(
                        lambda p: cls._filter_pkg(p, args.sources, args.binaries, skip), resolver
                    )
                )
            )

        # immediately drop the results, we just need to exhaust the iterator
        deque(
            cls._download_packages(downloader, u_resolver, pkgs, args.progress, args.json), maxlen=0
        )

    @classmethod
    def setup_parser(cls, parser):
        cls.parser_add_download_args(parser)
        cls.parser_add_source_binary_args(parser)
        parser.add_argument(
            "--skip-pkgs",
            metavar="SKIP",
            help="packages to exclude from the download, in package-list format",
        )
