import ctypes

from .misc_structs.cpu_context64 import (
    CONTEXT_AMD64,
    CONTEXT_CONTROL,
    CONTEXT_DEBUG_REGISTERS,
    CONTEXT_FLOATING_POINT,
    CONTEXT_FULL,
    CONTEXT_INTEGER,
    CONTEXT_SEGMENTS,
    CPU_CONTEXT,
    M128A,
)
from .misc_structs.minidump_descriptors import MINIDUMP_LOCATION_DESCRIPTOR
from .misc_structs.minidump_descriptors import MINIDUMP_MEMORY_DESCRIPTOR

from .streams.minidump_module_list import MINIDUMP_MODULE, VS_FIXEDFILEINFO
from .streams.minidump_thread_list import MINIDUMP_THREAD, get_minidump_thread_list
from .streams.minidump_thread_info_list import MINIDUMP_THREAD_INFO, MINIDUMP_THREAD_INFO_LIST
from .streams.minidump_unloaded_modules_list import MINIDUMP_UNLOADED_MODULE, MINIDUMP_UNLOADED_MODULE_LIST
from .streams.minidump_misc_info_2 import MINIDUMP_MISC_INFO_2
from .streams.minidump_system_info import CPU_INFORMATION, MINIDUMP_SYSTEM_INFO
from .streams.minidump_memory_info import MINIDUMP_MEMORY_DESCRIPTOR64, MINIDUMP_MEMORY_INFO_LIST, MINIDUMP_MEMORY_INFO
from .streams.minidump_handle_data import MINIDUMP_HANDLE_DATA_STREAM, MINIDUMP_HANDLE_DESCRIPTOR
from .minidump_header import MINIDUMP_DIRECTORY, MINIDUMP_HEADER, STREAM_TYPE, MINIDUMP_TYPE

# Sizes from minidumpapiset.h / winnt.h (AMD64). Checked at import so a layout
# mistake fails immediately instead of shifting every RVA in the output file.
_EXPECTED_SIZES = {
    M128A: 16,
    CPU_CONTEXT: 0x4D0,
    MINIDUMP_LOCATION_DESCRIPTOR: 8,
    MINIDUMP_MEMORY_DESCRIPTOR: 16,
    MINIDUMP_MEMORY_DESCRIPTOR64: 16,
    MINIDUMP_HEADER: 32,
    MINIDUMP_DIRECTORY: 12,
    MINIDUMP_THREAD: 48,
    MINIDUMP_THREAD_INFO: 64,
    MINIDUMP_THREAD_INFO_LIST: 12,
    VS_FIXEDFILEINFO: 52,
    MINIDUMP_MODULE: 108,
    MINIDUMP_UNLOADED_MODULE: 24,
    MINIDUMP_UNLOADED_MODULE_LIST: 12,
    MINIDUMP_MISC_INFO_2: 44,
    CPU_INFORMATION: 24,
    MINIDUMP_SYSTEM_INFO: 56,
    MINIDUMP_MEMORY_INFO: 48,
    MINIDUMP_MEMORY_INFO_LIST: 16,
    MINIDUMP_HANDLE_DATA_STREAM: 16,
    MINIDUMP_HANDLE_DESCRIPTOR: 32,
}
for _cls, _size in _EXPECTED_SIZES.items():
    if ctypes.sizeof(_cls) != _size:
        raise ImportError(
            f"{_cls.__name__} is {ctypes.sizeof(_cls)} bytes, expected {_size}"
        )

__all__ = [
    "CONTEXT_AMD64",
    "CONTEXT_CONTROL",
    "CONTEXT_DEBUG_REGISTERS",
    "CONTEXT_FLOATING_POINT",
    "CONTEXT_FULL",
    "CONTEXT_INTEGER",
    "CONTEXT_SEGMENTS",
    "CPU_CONTEXT",
    "CPU_INFORMATION",
    "M128A",
    "MINIDUMP_LOCATION_DESCRIPTOR",
    "MINIDUMP_MEMORY_DESCRIPTOR",
    "MINIDUMP_MODULE",
    "VS_FIXEDFILEINFO",
    "MINIDUMP_THREAD",
    "get_minidump_thread_list",
    "MINIDUMP_THREAD_INFO",
    "MINIDUMP_THREAD_INFO_LIST",
    "MINIDUMP_UNLOADED_MODULE",
    "MINIDUMP_MISC_INFO_2",
    "MINIDUMP_MEMORY_INFO_LIST",
    "MINIDUMP_MEMORY_DESCRIPTOR64",
    "MINIDUMP_MEMORY_INFO",
    "MINIDUMP_DIRECTORY",
    "MINIDUMP_HEADER",
    "MINIDUMP_UNLOADED_MODULE_LIST",
    "STREAM_TYPE",
    "MINIDUMP_TYPE",
    "MINIDUMP_HANDLE_DATA_STREAM",
    "MINIDUMP_SYSTEM_INFO",
    "MINIDUMP_HANDLE_DESCRIPTOR",
]
