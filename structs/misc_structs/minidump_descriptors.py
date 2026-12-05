import ctypes

from .._base import MinidumpStructure


class MINIDUMP_LOCATION_DESCRIPTOR(MinidumpStructure):
    _fields_ = [("DataSize", ctypes.c_uint32), ("RVA", ctypes.c_uint32)]


class MINIDUMP_MEMORY_DESCRIPTOR(MinidumpStructure):
    _fields_ = [
        ("StartOfMemoryRange", ctypes.c_uint64),
        ("Memory", MINIDUMP_LOCATION_DESCRIPTOR),
    ]
