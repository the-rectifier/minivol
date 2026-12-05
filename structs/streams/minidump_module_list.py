import ctypes

from .._base import MinidumpStructure
from ..misc_structs.minidump_descriptors import MINIDUMP_LOCATION_DESCRIPTOR


class VS_FIXEDFILEINFO(MinidumpStructure):
    _fields_ = [
        ("dwSignature", ctypes.c_uint32),
        ("dwStrucVersion", ctypes.c_uint32),
        ("dwFileVersionMS", ctypes.c_uint32),
        ("dwFileVersionLS", ctypes.c_uint32),
        ("dwProductVersionMS", ctypes.c_uint32),
        ("dwProductVersionLS", ctypes.c_uint32),
        ("dwFileFlagsMask", ctypes.c_uint32),
        ("dwFileFlags", ctypes.c_uint32),
        ("dwFileOS", ctypes.c_uint32),
        ("dwFileType", ctypes.c_uint32),
        ("dwFileSubtype", ctypes.c_uint32),
        ("dwFileDateMS", ctypes.c_uint32),
        ("dwFileDateLS", ctypes.c_uint32),
    ]


class MINIDUMP_MODULE(MinidumpStructure):
    _fields_ = [
        ("BaseOfImage", ctypes.c_uint64),
        ("SizeOfImage", ctypes.c_uint32),
        ("CheckSum", ctypes.c_uint32),
        ("TimeDateStamp", ctypes.c_uint32),
        ("ModuleNameRva", ctypes.c_uint32),  # -> MINIDUMP_STRING
        ("VersionInfo", VS_FIXEDFILEINFO),
        ("CvRecord", MINIDUMP_LOCATION_DESCRIPTOR),
        ("MiscRecord", MINIDUMP_LOCATION_DESCRIPTOR),
        ("Reserved0", ctypes.c_uint64),
        ("Reserved1", ctypes.c_uint64),
    ]
    _module_name = b""
    _code_view = b""

    def size(self) -> int:
        return len(bytes(self)) + len(self._module_name) + len(self._code_view)
