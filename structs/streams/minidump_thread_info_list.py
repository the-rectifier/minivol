import ctypes

from .._base import MinidumpStructure


class MINIDUMP_THREAD_INFO(MinidumpStructure):
    _fields_ = [
        ("ThreadId", ctypes.c_uint32),
        ("DumpFlags", ctypes.c_uint32),
        ("DumpError", ctypes.c_uint32),
        ("ExitStatus", ctypes.c_uint32),
        ("CreateTime", ctypes.c_uint64),
        ("ExitTime", ctypes.c_uint64),
        ("KernelTime", ctypes.c_uint64),
        ("UserTime", ctypes.c_uint64),
        ("StartAddress", ctypes.c_uint64),
        ("Affinity", ctypes.c_uint64),
    ]


class MINIDUMP_THREAD_INFO_LIST(MinidumpStructure):
    _fields_ = [
        ("SizeOfHeader", ctypes.c_uint32),
        ("SizeOfEntry", ctypes.c_uint32),
        ("NumberOfEntries", ctypes.c_uint32),
    ]
    # Annotation only: a class-level ``= []`` default would be one list shared
    # by every instance. Assign a fresh list per instance before using it.
    _thread_info_list: list[MINIDUMP_THREAD_INFO]
