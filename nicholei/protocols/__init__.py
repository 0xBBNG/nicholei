from .base import Block, SkipBlock
from .exec import ExecBlock
from .file import FileBlock
from .http import HTTPBlock
from .mobsf import MobSFBlock

PROTOCOLS: dict[str, type[Block]] = {
    "mobsf": MobSFBlock,
    "file": FileBlock,
    "exec": ExecBlock,
    "http": HTTPBlock,
}

__all__ = ["Block", "SkipBlock", "PROTOCOLS"]
