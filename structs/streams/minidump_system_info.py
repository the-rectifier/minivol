import ctypes

from .._base import MinidumpStructure, MinidumpUnion


class X86_CPU_INFO(MinidumpStructure):
    _fields_ = [
        ("VendorId", ctypes.c_uint32 * 3),
        ("VersionInformation", ctypes.c_uint32),
        ("FeatureInformation", ctypes.c_uint32),
        ("AMDExtendedCpuFeatures", ctypes.c_uint32),
    ]


class OTHER_CPU_INFO(MinidumpStructure):
    _fields_ = [("ProcessorFeatures", ctypes.c_uint64 * 2)]


class CPU_INFORMATION(MinidumpUnion):
    """union { X86CpuInfo; OtherCpuInfo; } (24 bytes).

    X86CpuInfo is anonymous, so ``Cpu.VendorId`` etc. still work directly;
    ``Cpu.OtherCpuInfo.ProcessorFeatures`` is the other view.
    """

    _anonymous_ = ("X86CpuInfo",)
    _fields_ = [
        ("X86CpuInfo", X86_CPU_INFO),
        ("OtherCpuInfo", OTHER_CPU_INFO),
    ]


class MINIDUMP_SYSTEM_INFO(MinidumpStructure):
    _fields_ = [
        ("ProcessorArchitecture", ctypes.c_ushort),
        ("ProcessorLevel", ctypes.c_ushort),
        ("ProcessorRevision", ctypes.c_ushort),
        ("NumberOfProcessors", ctypes.c_ubyte),
        ("ProductType", ctypes.c_ubyte),
        ("MajorVersion", ctypes.c_uint32),
        ("MinorVersion", ctypes.c_uint32),
        ("BuildNumber", ctypes.c_uint32),
        ("PlatformId", ctypes.c_uint32),
        ("CSDVersionRva", ctypes.c_uint32),
        ("SuiteMask", ctypes.c_ushort),
        ("Reserved", ctypes.c_ushort),
        ("Cpu", CPU_INFORMATION),
    ]
