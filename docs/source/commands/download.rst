``download`` command
====================

.. automodule:: debsbom.commands.download.DownloadCmd

.. argparse::
    :module: debsbom.cli
    :func: setup_parser
    :prog: debsbom
    :path: download

Resolvers
---------

The ``--resolver`` option selects where packages are looked up. The :doc:`/commands/enrich` uses the same resolvers.

*   ``debian-snapshot`` (default): the Debian snapshot archive (snapshot.debian.org).
*   ``debian-mirror``: an APT repository, e.g. a Debian mirror or a repository created with ``reprepro``.

Further resolvers can be provided by :doc:`/plugins`. Packages excluded with ``--sources``, ``--binaries`` or ``--skip-pkgs`` are not resolved.

APT Repositories
~~~~~~~~~~~~~~~~

The ``debian-mirror`` resolver searches a single APT repository, configured with its archive root (``--mirror-url``), suites (``--mirror-suite``) and components (``--mirror-component``):

.. code-block:: bash

    debsbom --json download \
        --resolver debian-mirror \
        --mirror-url https://deb.debian.org/debian \
        --mirror-suite trixie \
        --mirror-component main \
        --sources --binaries \
        sbom.spdx.json

The archive root is an ``http``, ``https`` or ``file`` URL with an absolute path, without credentials, query or fragment. Repository settings are not taken from the SBOM, apt configuration or host.

Suites and components can be repeated and are searched in the given order. The first matching package is used. Standard repository indexes are located below ``dists``:

*   ``<root>/dists/<suite>/<component>/source/Sources``
*   ``<root>/dists/<suite>/<component>/binary-<arch>/Packages``

A suite ending with ``/`` selects a flat repository, e.g. ``./`` or ``sub/dir/``. Its indexes are ``<root>/<path>/Sources`` and ``<root>/<path>/Packages``. Flat suites have no components and cannot be combined with standard suites or ``--mirror-architecture``.

Indexes are tried as xz, gzip and uncompressed files. The resolver requires python-apt: libapt decompresses and parses the indexes. Missing indexes are treated as empty; invalid metadata is an error. File paths in the indexes are relative to the archive root.

Only the configured archive is searched. Debian security updates, for example, require ``https://security.debian.org/debian-security`` with a suite such as ``trixie-security``.

Packages must match the name and full version, and binaries also the architecture. The strongest checksum shared with the SBOM is compared, and mismatching candidates are skipped. Without an SBOM checksum, the first match is used.

For sources, the ``.dsc`` file is retrieved during resolution and checked against the source index and any SBOM checksum. Its contents must agree with the index. All referenced files are downloaded into the same directory.

For ``Architecture: all`` packages, ``--mirror-architecture`` selects the architecture-specific indexes to search; otherwise those listed in ``Release`` or ``InRelease`` are used. A separate ``binary-all`` index is also searched if announced by the repository, or if no release metadata is available. If ``all`` is explicitly selected, only the specified indexes are searched. For large repositories, specify the architectures in the SBOM to avoid searching every architecture. The host architecture is never assumed; resolution fails if no architecture can be determined. Other binaries use only the index of their own architecture.

Snapshot Fallback
~~~~~~~~~~~~~~~~~

Mirrors may no longer contain older versions. ``--snapshot-fallback`` looks up packages missing from the repository on snapshot.debian.org. It is disabled by default because this sends package names and versions to a public service.

Fallback applies only when no matching package is found, including checksum mismatches. Network, authentication and metadata errors do not trigger it. All files of a package use the same resolver.

All packages are resolved before downloading. If a mirror file cannot be downloaded afterwards, it is not retried on snapshot.debian.org.

Caching
~~~~~~~

Snapshot results, including missing packages, are stored in ``<outdir>/.cache/debian-snapshot``. The fallback shares this cache unless a plugin replaces ``debian-snapshot``; the mirror is always searched first.

Mirror results are not cached across runs. Indexes are retrieved and parsed at most once per run.

Trust and Limits
~~~~~~~~~~~~~~~~

The resolver checks metadata for safe relative paths, valid checksums and consistent sizes. Downloads are verified against the metadata; binaries and ``.dsc`` files are also checked against any SBOM checksum.

These checks do not authenticate the repository. Signatures of ``Release`` and ``InRelease`` files and their index checksums are not verified; without an SBOM checksum, consistent metadata alone does not establish package identity. Repository authentication is tracked in `issue #282 <https://github.com/siemens/debsbom/issues/282>`__.

Metadata requests have connection and read timeouts, but no size, total duration or memory limits. Parsed indexes remain in memory until the run ends.

Download Locations
~~~~~~~~~~~~~~~~~~

Files are stored in ``<outdir>/sources/<archive>/`` and ``<outdir>/binaries/<archive>/``. For mirrors, ``<archive>`` is derived from the repository URL, e.g. ``mirror_deb.debian.org_debian``. Files resolved by the Snapshot fallback use the Snapshot layout. Source package files stay together for the :doc:`/commands/source-merge`.

The ``source`` field is the selected download URL, not a permanent package identifier or proof of retrieval in this run. Mirrors may remove old versions. A mirror does not change a package's PURL or origin information.

JSON Output Schema
------------------

When the application is run with JSON output enabled (via the ``--json`` flag),
status messages are emitted as single-line JSON objects to standard output.
Each line represents one file of a resolved package, or a package that could not be resolved.

The schema for these JSON objects is as follows:

.. literalinclude:: ../../../src/debsbom/schema/schema-download.json
   :language: json

Fields
~~~~~~

Only **status** and **package** are always present. Other fields are omitted if their
value is not available, instead of being set to an empty string or ``null``.

*   **status**:
    The status of the download operation. This field will contain one of the
    following predefined values from the :py:class:`DownloadStatus` enum:

    *   ``"ok"``: The file was either successfully downloaded or found in the cache.
        Its size and checksum were verified if the expected values were known.
    *   ``"checksum_mismatch"``: The downloaded file's size or checksum did not match
        the expected value.
    *   ``"not_found"``: The requested file or package could not be located.

*   **package**:
    An object identifying the package, with its ``name``, its ``version`` as a string
    and its package URL (``purl``).

*   **filename**:
    The name of the processed file, if known.

*   **path**:
    The absolute path to the downloaded file. Only present if the status is ``"ok"``.

*   **source**:
    The URL selected for downloading the file (see `Download Locations`_).
    Required for ``"ok"`` and ``"checksum_mismatch"``; optional for ``"not_found"``.

For example, a package that could not be resolved is reported as:

.. code-block:: json

    {"status": "not_found", "package": {"name": "example-package", "version": "1.0-1", "purl": "pkg:deb/debian/example-package@1.0-1?arch=amd64"}}
