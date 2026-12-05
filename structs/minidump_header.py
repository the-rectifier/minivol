import enum
import ctypes

from ._base import MinidumpStructure
from .misc_structs.minidump_descriptors import MINIDUMP_LOCATION_DESCRIPTOR

class STREAM_TYPE(enum.Enum):
    UnusedStream = 0
    ReservedStream0 = 1
    ReservedStream1 = 2
    ThreadListStream = 3
    ModuleListStream = 4
    MemoryListStream = 5
    ExceptionStream = 6
    SystemInfoStream = 7
    ThreadExListStream = 8
    Memory64ListStream = 9
    CommentStreamA = 10
    CommentStreamW = 11
    HandleDataStream = 12
    FunctionTableStream = 13
    UnloadedModuleListStream = 14
    MiscInfoStream = 15
    MemoryInfoListStream = 16
    ThreadInfoListStream = 17
    HandleOperationListStream = 18
    TokenStream = 19
    JavaScriptDataStream = 20
    SystemMemoryInfoStream = 21
    ProcessVmCountersStream = 22
    IptTraceStream = 23
    ThreadNamesStream = 24
    ceStreamNull = 0x8000
    ceStreamSystemInfo = 0x8001
    ceStreamException = 0x8002
    ceStreamModuleList = 0x8003
    ceStreamProcessList = 0x8004
    ceStreamThreadList = 0x8005
    ceStreamThreadContextList = 0x8006
    ceStreamThreadCallStackList = 0x8007
    ceStreamMemoryVirtualList = 0x8008
    ceStreamMemoryPhysicalList = 0x8009
    ceStreamBucketParameters = 0x800A
    ceStreamProcessModuleMap = 0x800B
    ceStreamDiagnosisList = 0x800C
    LastReservedStream = 0xFFFF

class MINIDUMP_TYPE(enum.Enum):
    MiniDumpNormal = 0x00000000
    MiniDumpWithDataSegs = 0x00000001
    MiniDumpWithFullMemory = 0x00000002
    MiniDumpWithHandleData = 0x00000004
    MiniDumpFilterMemory = 0x00000008
    MiniDumpScanMemory = 0x00000010
    MiniDumpWithUnloadedModules = 0x00000020
    MiniDumpWithIndirectlyReferencedMemory = 0x00000040
    MiniDumpFilterModulePaths = 0x00000080
    MiniDumpWithProcessThreadData = 0x00000100
    MiniDumpWithPrivateReadWriteMemory = 0x00000200
    MiniDumpWithoutOptionalData = 0x00000400
    MiniDumpWithFullMemoryInfo = 0x00000800
    MiniDumpWithThreadInfo = 0x00001000
    MiniDumpWithCodeSegs = 0x00002000
    MiniDumpWithoutAuxiliaryState = 0x00004000
    MiniDumpWithFullAuxiliaryState = 0x00008000
    MiniDumpWithPrivateWriteCopyMemory = 0x00010000
    MiniDumpIgnoreInaccessibleMemory = 0x00020000
    MiniDumpWithTokenInformation = 0x00040000
    MiniDumpWithModuleHeaders = 0x00080000
    MiniDumpFilterTriage = 0x00100000
    MiniDumpWithAvxXStateContext = 0x00200000
    MiniDumpWithIptTrace = 0x00400000
    MiniDumpScanInaccessiblePartialPages = 0x00800000
    MiniDumpFilterWriteCombinedMemory = 0x01000000
    MiniDumpValidTypeFlags = 0x01ffffff


class MINIDUMP_HEADER(MinidumpStructure):
    """
    typedef struct _MINIDUMP_HEADER {
        ULONG32 Signature;
        ULONG32 Version;
        ULONG32 NumberOfStreams;
        RVA     StreamDirectoryRva;
        ULONG32 CheckSum;
        union {
            ULONG32 Reserved;
            ULONG32 TimeDateStamp;
        };
        ULONG64 Flags;
    } MINIDUMP_HEADER, *PMINIDUMP_HEADER;
    """
    
    _fields_ = [
        ("Signature", ctypes.c_uint32),
        ("Version", ctypes.c_uint32),
        ("NumberOfStreams", ctypes.c_uint32),
        ("StreamDirectoryRva", ctypes.c_uint32),
        ("Checksum", ctypes.c_uint32),
        ("TimeDateStamp", ctypes.c_uint32),
        ("Flags", ctypes.c_uint64),
    ]


class MINIDUMP_DIRECTORY(MinidumpStructure):
    """
    typedef struct _MINIDUMP_DIRECTORY {
        ULONG32                      StreamType;
        MINIDUMP_LOCATION_DESCRIPTOR Location;
    } MINIDUMP_DIRECTORY, *PMINIDUMP_DIRECTORY;
    """

    _fields_ = [
        ("StreamType", ctypes.c_uint32),
        ("Location", MINIDUMP_LOCATION_DESCRIPTOR),
        # ("__alignment", ctypes.c_uint32)
    ]
    
    _rva = 0
