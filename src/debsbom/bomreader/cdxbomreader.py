# Copyright (C) 2025 Siemens
#
# SPDX-License-Identifier: MIT

from io import TextIOBase

from .bomreader import BomReader
from ..sbom import CDXType

import json
from pathlib import Path
from cyclonedx.model.bom import Bom


class CdxBomReader(BomReader, CDXType):
    """Base class for CycloneDX SBOM importers"""

    # specVersion of the read SBOM, as the Bom model does not keep it
    spec_version: str | None = None

    def _read_json(self, json_obj) -> Bom:
        bom = Bom.from_json(json_obj)
        self.spec_version = json_obj.get("specVersion")
        return bom


class CdxBomFileReader(CdxBomReader):
    """Import a CycloneDX SBOM from a file"""

    def __init__(self, filename: Path):
        self.filename = filename

    def read(self) -> Bom:
        with open(self.filename, "r") as f:
            return self._read_json(json.load(f))


class CdxBomStreamReader(CdxBomReader):
    """Import a CycloneDX SBOM from a file stream"""

    def __init__(self, stream: TextIOBase):
        self.stream = stream

    def read(self) -> Bom:
        return self._read_json(json.load(self.stream))


class CdxBomJsonReader(CdxBomReader):
    """Import a CycloneDX SBOM from a json object"""

    def __init__(self, json_obj):
        self.json_obj = json_obj

    def read(self) -> Bom:
        return self._read_json(self.json_obj)
