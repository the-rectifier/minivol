import ctypes

from .._base import MinidumpStructure


class MINIDUMP_MEMORY_INFO(MinidumpStructure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64),
        ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", ctypes.c_uint32),
        ("__alignment1", ctypes.c_uint32),
        ("RegionSize", ctypes.c_uint64),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("__alignment2", ctypes.c_uint32),
    ]
    _memory = b""


class MINIDUMP_MEMORY_INFO_LIST(MinidumpStructure):
    _fields_ = [
        ("SizeOfHeader", ctypes.c_uint32),
        ("SizeOfEntry", ctypes.c_uint32),
        ("NumberOfEntries", ctypes.c_uint64),
    ]


class MINIDUMP_MEMORY_DESCRIPTOR64(MinidumpStructure):
    _fields_ = [
        ("StartOfMemoryRange", ctypes.c_uint64),
        ("DataSize", ctypes.c_uint64),
    ]


"""
typedef struct _MINIDUMP_MEMORY64_LIST {
    ULONG64                      NumberOfMemoryRanges;
    RVA64                        BaseRva;
    MINIDUMP_MEMORY_DESCRIPTOR64 MemoryRanges[0];
} MINIDUMP_MEMORY64_LIST, *PMINIDUMP_MEMORY64_LIST;
"""
