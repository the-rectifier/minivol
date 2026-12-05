import ctypes

from .._base import MinidumpStructure
from ..misc_structs.minidump_descriptors import (
    MINIDUMP_LOCATION_DESCRIPTOR,
    MINIDUMP_MEMORY_DESCRIPTOR,
)


class MINIDUMP_THREAD(MinidumpStructure):
    _fields_ = [
        ("ThreadId", ctypes.c_uint32),
        ("SuspendCount", ctypes.c_uint32),
        ("PriorityClass", ctypes.c_uint32),
        ("Priority", ctypes.c_uint32),
        ("Teb", ctypes.c_uint64),
        ("Stack", MINIDUMP_MEMORY_DESCRIPTOR),
        ("ThreadContext", MINIDUMP_LOCATION_DESCRIPTOR),
    ]
    # additional field to store _CONTEXT struct
    _cpu_ctx = b""
    # Will need to check if correct!
    _stack = b""

    def set_priority_class(self, priority_class):
        ## TODO: Figure this out
        # https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.basepriority?view=net-9.0
        # https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.processpriorityclass?view=net-9.0#system-diagnostics-processpriorityclass-idle
        mapping = {
            8: 32,  # NormalPriority
            4: 64,  # IdlePriority
            13: 128,  # HighPriority
            24: 256,  # RealTimePriority
        }
        self.PriorityClass = mapping.get(priority_class, 32)

    def size(self) -> int:
        return len(bytes(self)) + len(self._cpu_ctx) + len(self._stack)


def get_minidump_thread_list(n_threads):
    class MINIDUMP_THREAD_LIST(MinidumpStructure):
        _fields_ = [
            ("NumberOfThreads", ctypes.c_uint32),
            ("Threads", MINIDUMP_THREAD * n_threads),
        ]
        _thread_list: list[MINIDUMP_THREAD]

    return MINIDUMP_THREAD_LIST()
