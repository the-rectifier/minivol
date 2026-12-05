import ctypes


class MinidumpStructure(ctypes.LittleEndianStructure):
    """Base for every MINIDUMP_* structure.

    minidumpapiset.h wraps all of its definitions in ``#include <pshpack4.h>``,
    so the on-disk layout is little-endian with 4-byte packing. ``_layout_ = "ms"``
    states that MSVC layout explicitly (Python 3.14+ warns without it and 3.19
    will refuse ``_pack_`` on its own).
    """

    _pack_ = 4
    _layout_ = "ms"


class MinidumpUnion(ctypes.LittleEndianUnion):
    _pack_ = 4
    _layout_ = "ms"
