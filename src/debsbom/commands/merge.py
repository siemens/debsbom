# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from .output import SbomOutput
from ..bomreader.bomreader import BomReader
from ..bomwriter.bomwriter import SerializerOpts
from .input import GenerateInput, SbomInput
from ..util.progress import progress_cb
from ..merge.merge import SbomMerger
from ..sbom import SBOMType


class MergeCmd(GenerateInput, SbomInput):
    """Merge multiple SBOMs into a single one."""

    @classmethod
    def run(cls, args):
        readers = cls.create_sbom_processors(
            args, BomReader, sbom_args=["sboms"], sbom_allow_multiple=True
        )
        sbom_types = set([r.sbom_type() for r in readers])
        if len(sbom_types) > 1:
            raise ValueError("can not merge mixed SPDX and CycloneDX documents")
        sbom_type = readers[0].sbom_type()

        docs = [r.read() for r in readers]
        sbom_merger = SbomMerger.create(
            sbom_type,
            distro_name=args.distro_name,
            distro_supplier=args.distro_supplier,
            distro_version=args.distro_version,
            base_distro_vendor=args.base_distro_vendor,
            distro_summary=args.distro_summary,
            spdx_namespace=args.spdx_namespace,
            cdx_serialnumber=args.cdx_serialnumber,
            timestamp=args.timestamp,
            omit_roots=args.omit_roots,
        )
        bom = sbom_merger.merge(docs, progress_cb=progress_cb if args.progress else None)
        opts = None
        if sbom_type == SBOMType.CycloneDX:
            opts = SerializerOpts.create(sbom_type, args.cdx_schema_version)
        SbomOutput.write_out_arg(bom, sbom_type, args.out, args.validate, opts)

    @classmethod
    def setup_parser(cls, parser):
        cls.parser_add_generate_input_args(parser, default_out="merged")
        cls.parser_add_sbom_input_args(parser, required=True, sbom_args=["sboms"], multi_input=True)
        parser.add_argument(
            "--omit-roots",
            action="store_true",
            help="omit root nodes when merging SBOMs, this will place all packages directly under a shared new root",
        )
