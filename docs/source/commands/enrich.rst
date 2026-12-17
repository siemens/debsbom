``enrich`` command
==================

The command enriches an SBOM with additional information retrieved from non-local sources.
It uses the resolvers and options of the :doc:`/commands/download`: ``debian-snapshot`` by default, or ``debian-mirror`` for an APT repository.
Packages with no missing information are neither resolved nor downloaded.

The download location is the selected URL of the ``.deb`` or ``.dsc`` file. Mirrors may remove old versions, so this URL is not necessarily permanent. Use ``--no-download-location`` to omit it.

.. note::
   This command might require internet access, depending on the resolver that is used.

.. automodule:: debsbom.commands.enrich.EnrichCmd

.. argparse::
    :module: debsbom.cli
    :func: setup_parser
    :prog: debsbom
    :path: enrich
