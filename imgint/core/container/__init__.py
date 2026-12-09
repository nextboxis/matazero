"""Container readers and registry."""

from imgint.core.container.base import ContainerReader
from imgint.core.container.registry import ContainerRegistry
from imgint.core.container.jpeg import JpegContainerReader
from imgint.core.container.png import PngContainerReader
from imgint.core.container.tiff import TiffContainerReader
from imgint.core.container.riff import RiffContainerReader
from imgint.core.container.bmff import BmffContainerReader
from imgint.core.container.gif import GifContainerReader
from imgint.core.container.bmp import BmpContainerReader
from imgint.core.container.office import OfficeContainerReader
from imgint.core.container.psd_svg import PsdContainerReader, SvgContainerReader


def create_default_container_registry() -> ContainerRegistry:
    reg = ContainerRegistry()
    reg.register(JpegContainerReader())
    reg.register(PngContainerReader())
    reg.register(TiffContainerReader())
    reg.register(RiffContainerReader())
    reg.register(BmffContainerReader())
    reg.register(GifContainerReader())
    reg.register(BmpContainerReader())
    reg.register(OfficeContainerReader())
    reg.register(PsdContainerReader())
    reg.register(SvgContainerReader())
    return reg


__all__ = [
    "ContainerReader",
    "ContainerRegistry",
    "JpegContainerReader",
    "PngContainerReader",
    "TiffContainerReader",
    "RiffContainerReader",
    "BmffContainerReader",
    "GifContainerReader",
    "BmpContainerReader",
    "OfficeContainerReader",
    "PsdContainerReader",
    "SvgContainerReader",
    "create_default_container_registry",
]
