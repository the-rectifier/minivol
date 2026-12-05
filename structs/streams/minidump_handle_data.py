import ctypes

from .._base import MinidumpStructure


class MINIDUMP_HANDLE_DATA_STREAM(MinidumpStructure):
    _fields_ = [
        ("SizeOfHeader", ctypes.c_uint32),
        ("SizeOfDescriptor", ctypes.c_uint32),
        ("NumberOfDescriptors", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
    ]


class MINIDUMP_HANDLE_DESCRIPTOR(MinidumpStructure):
    _fields_ = [
        ("Handle", ctypes.c_uint64),
        ("TypeNameRva", ctypes.c_uint32),
        ("ObjectNameRva", ctypes.c_uint32),
        ("Attributes", ctypes.c_uint32),
        ("GrantedAccess", ctypes.c_uint32),
        ("HandleCount", ctypes.c_uint32),
        ("PointerCount", ctypes.c_uint32),
    ]
    _type_name = b""
    _object_name = b""

    def size(self) -> int:
        return ctypes.sizeof(self) + len(self._type_name) + len(self._object_name)
