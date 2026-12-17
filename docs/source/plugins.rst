Plugins
=======

``debsbom`` provides plugin capability for select functionality.

Resolver Plugin
---------------

The ``download`` and ``enrich`` commands use a resolver to find package download locations. Select it with ``--resolver``: ``debian-snapshot`` (default) or ``debian-mirror`` for APT repositories. See :doc:`/commands/download`.

Builders of custom Debian distributions might have different repositories where packages can be downloaded from. Some of these solutions might not be publicly available, or its implementation not relevant for the general public for some other reason. In these cases code for a resolver for these repositories should not land in ``debsbom`` proper, but we still want to give the option to use it as a fully integrated part of ``debsbom``.

A resolver plugin provides an additional choice for the ``--resolver`` option, which can be selected in the CLI once the plugin is loaded.

Implementing a Resolver Plugin
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Plugin discovery happens by entry points. ``debsbom`` specifically looks for the ``debsbom.download.resolver`` entry point. The name of the entry point is the name of the resolver, and its content is a setup function for a resolver. The signature of the setup function looks like this:

.. code-block:: python

    from request import Session
    from debsbom.download.plugin import Resolver

    def setup_resolver(session: Session) -> Resolver
        pass

The passed in ``request.Session`` is later used by ``debsbom`` to download the packages. It is not required to use it, but consider reusing it instead of opening a new session.

The setup function receives only the session. Mirror options (``--mirror-*`` and ``--snapshot-fallback``) apply only to the built-in ``debian-mirror`` resolver, not plugins. Plugins can replace built-in resolvers by using the same name.

The Snapshot fallback always uses the built-in Snapshot resolver. It shares the ``debian-snapshot`` cache unless a plugin replaces that resolver.

A resolver using the default cache gets a persistent cache in ``<outdir>/.cache/<resolver name>``, keyed by PURL and checksums. This also applies to plugins replacing built-in resolvers; the built-in mirror resolver does not persist results.

The resolver itself needs to inherit from the ``Resolver`` class. See the documentation here: :ref:`package-resolving-label`. The important part here is implementing the ``resolve`` function, which takes a package representation and returns a list of ``RemoteFile``, the locations from where files associated with the package can be downloaded. A minimal implementation could look like this:

.. code-block:: python

    from request import Session
    from debsbom.download.plugin import Package, RemoteFile, Resolver, ResolveError

    class MyResolver(Resolver):

        def resolve(self, pkg: Package) -> list[RemoteFile]:
            try:
                my_remotefile = get_remotefile(pkg)
            except Exception as e:
                raise ResolveError
            return my_remotefile

All functionality required for implementing a plugin is exposed in the ``debsbom.download.plugin`` module.

A full example implementation can be found in the `debsbom-plugin-examples <https://github.com/Urist-McGit/debsbom-plugin-examples>`_ repository, which is kept up to date for all releases.
