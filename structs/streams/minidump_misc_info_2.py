import ctypes

from .._base import MinidumpStructure


class MINIDUMP_MISC_INFO_2(MinidumpStructure):
    _fields_ = [
        ("SizeOfInfo", ctypes.c_uint32),
        ("Flags1", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("ProcessCreateTime", ctypes.c_uint32),
        ("ProcessUserTime", ctypes.c_uint32),
        ("ProcessKernelTime", ctypes.c_uint32),
        ("ProcessorMaxMhz", ctypes.c_uint32),
        ("ProcessorCurrentMhz", ctypes.c_uint32),
        ("ProcessorMhzLimit", ctypes.c_uint32),
        ("ProcessorMaxIdleState", ctypes.c_uint32),
        ("ProcessorCurrentIdleState", ctypes.c_uint32),
    ]
