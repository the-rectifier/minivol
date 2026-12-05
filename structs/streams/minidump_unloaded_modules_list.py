import ctypes

from .._base import MinidumpStructure


class MINIDUMP_UNLOADED_MODULE(MinidumpStructure):
    _fields_ = [
        ("BaseOfImage", ctypes.c_uint64),
        ("SizeOfImage", ctypes.c_uint32),
        ("Checksum", ctypes.c_uint32),
        ("TimeDateStamp", ctypes.c_uint32),
        ("ModuleNameRVA", ctypes.c_uint32),
    ]
    _module_name = b""

    def size(self) -> int:
        return len(bytes(self)) + len(self._module_name)


class MINIDUMP_UNLOADED_MODULE_LIST(MinidumpStructure):
    _fields_ = [
        ("SizeOfHeader", ctypes.c_uint32),
        ("SizeOfEntry", ctypes.c_uint32),
        ("NumberOfEntries", ctypes.c_uint32),
    ]
