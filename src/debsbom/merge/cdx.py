# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from collections.abc import Callable
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.dependency import Dependency
import itertools
import logging
from sortedcontainers import SortedSet
from uuid import uuid4

from ..util.checksum import NoMatchingDigestError, verify_best_matching_digest
from ..util.checksum_cdx import checksum_dict_from_cdx

from .merge import DuplicateRootNodeError, SbomMerger
from ..generate.cdx import make_distro_component, make_metadata

logger = logging.getLogger(__name__)


class CdxSbomMerger(SbomMerger):
    def _merge_component(self, component: Component, other: Component):
        # merge all fields that we use in our SBOMs, all other fields
        # are either part of the PURL or the PURL itself, and these
        # must match before merging
        try:
            verify_best_matching_digest(
                checksum_dict_from_cdx(component.hashes),
                checksum_dict_from_cdx(other.hashes),
            )
        except NoMatchingDigestError:
            pass
        if component.hashes is None:
            component.hashes = SortedSet([])
        for other_hash in other.hashes or []:
            if other_hash not in component.hashes:
                component.hashes.add(other_hash)

        if component.supplier is None:
            component.supplier = other.supplier
        if component.external_references is None:
            component.external_references = other.external_references
        if component.group is None:
            component.group = other.group
        # License repository with potentially no licenses
        if not component.licenses:
            component.licenses = other.licenses

    def _merge_dependency(self, dependency: Dependency, other: Dependency):
        for dep in other.dependencies:
            if dep not in dependency.dependencies:
                dependency.dependencies.add(dep)

    def merge(
        self, sboms: list[Bom], progress_cb: Callable[[int, int, str], None] | None = None
    ) -> Bom:
        components = {}
        non_purl_components = []

        dependencies = {}

        root_components = []
        ref_map = {}

        num_steps = 0
        cur_step = 0
        if progress_cb:
            for sbom in sboms:
                num_steps += len(sbom.components) + len(sbom.dependencies)

        distro_component = make_distro_component(
            self.distro_name, self.distro_version, self.distro_supplier, self.distro_summary
        )

        for sbom in sboms:
            logger.info(f"Processing BOM '{sbom.metadata.component.name}'")
            if not self.omit_roots and (
                sbom.metadata.component.bom_ref.value
                in map(lambda c: c.bom_ref.value, root_components)
                or sbom.metadata.component.bom_ref.value == distro_component.bom_ref.value
            ):
                raise DuplicateRootNodeError(
                    f"duplicate root component: '{sbom.metadata.component.bom_ref.value}', consider generating the SBOMs with a different --distro-name to replace the duplicate reference"
                )
            if self.omit_roots:
                ref_map[sbom.metadata.component.bom_ref] = distro_component.bom_ref

            root_components.append(sbom.metadata.component)

            if not self.omit_roots:
                # only the non-purl components are added to the SBOM, and we do not want
                # to add the root components to the SBOM here
                non_purl_components.append(sbom.metadata.component)

            for component in sbom.components:
                if progress_cb:
                    progress_cb(cur_step, num_steps, component.name)
                    cur_step += 1
                purl = component.purl
                if purl is None:
                    logger.warning(f"missing PURL for component '{component.name}'")
                    non_purl_components.append(component)
                    continue
                if purl in components:
                    logger.debug(f"Merging CDX component '{purl}'")
                    self._merge_component(components[purl], component)
                    # remember which bom refs map so we can fix them up later
                    ref_map[component.bom_ref] = components[purl].bom_ref
                else:
                    logger.debug(f"Adding CDX component '{purl}'")
                    components[purl] = component

            for dep in sbom.dependencies:
                if progress_cb:
                    ref_str = str(dep.ref)
                    progress_cb(cur_step, num_steps, f"Dependency: {ref_str}")
                    cur_step += 1
                # fix up bom refs, the hash of a dependency depends on them so create a new one
                dep = Dependency(
                    ref=ref_map.get(dep.ref, dep.ref),
                    dependencies=[
                        Dependency(ref=ref_map.get(d.ref, d.ref)) for d in dep.dependencies
                    ],
                )

                if dep.ref in dependencies:
                    self._merge_dependency(dependencies[dep.ref], dep)
                else:
                    dependencies[dep.ref] = dep

        bom_metadata = make_metadata(distro_component, self.timestamp)

        if not self.omit_roots:
            distro_deps = []
            for root_component in root_components:
                distro_deps.append(Dependency(ref=root_component.bom_ref))

            dependency = Dependency(
                ref=distro_component.bom_ref,
                dependencies=distro_deps,
            )

            logger.debug(f"Created distro dependency: {dependency}")
            dependencies[dependency.ref] = dependency

        if self.cdx_serialnumber is None:
            serial_number = uuid4()
        else:
            serial_number = self.cdx_serialnumber

        components = itertools.chain(components.values(), non_purl_components)

        bom = Bom(
            serial_number=serial_number,
            metadata=bom_metadata,
            components=list(components),
            dependencies=dependencies.values(),
        )

        return bom
