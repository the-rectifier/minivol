#!/usr/bin/env python
"""A small tool that exports a minidump from a complete memory snapshot using Volatility behind the scenes"""

import argparse
import bisect
import ctypes
import logging
import os
import struct
import sys
import time
from contextlib import contextmanager
from ctypes import sizeof
from dataclasses import dataclass
from typing import Any, BinaryIO, Callable, Iterator

import volatility3.plugins
from volatility3 import framework
from volatility3.cli.volshell import windows as volshell_windows
from volatility3.framework import automagic, constants, contexts, exceptions, interfaces
from volatility3.framework.automagic import stacker
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.symbols.windows import extensions
from volatility3.plugins.windows import (
    handles,
    info,
    kpcrs,
    pe_symbols,
    pslist,
    vadinfo,
)
from volatility3.plugins.windows.registry import hivelist

from rich.console import Console
from rich.logging import RichHandler
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from structs import *
from utils import create_minidump_string


# All terminal output goes through these: logs, progress bars and status lines
# on stderr; the final summary table on stdout.
# soft_wrap: don't break long lines (paths) at 80 columns when piped
console = Console(stderr=True, soft_wrap=True)
# Not a terminal (piped or redirected): rich would wrap the table at 80
# columns, so let it take its natural width instead.
out_console = Console(width=None if sys.stdout.isatty() else 400)
vollog = logging.getLogger("minivol")

# The progress display currently on screen, if any. pop_shell() pauses it,
# since a live display and an interactive shell can't share the terminal.
_live_progress: Progress | None = None


@contextmanager
def live_progress(*columns) -> Iterator[Progress]:
    """A rich Progress that log messages and console.print() appear above."""
    global _live_progress
    with Progress(*columns, console=console, transient=True) as progress:
        _live_progress = progress
        try:
            yield progress
        finally:
            _live_progress = None


def setup_logging(verbosity: int) -> None:
    """0: warnings and errors only. -v: minivol's debug messages (why a thread,
    module or region was skipped) plus Volatility's info. -vv: everything,
    Volatility's debug output included."""
    logging.basicConfig(
        level=logging.DEBUG if verbosity >= 2 else logging.WARNING,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, show_path=False, rich_tracebacks=True)],
        # Importing volatility3.cli (volshell does) already put a WARNING-level
        # stderr handler on the root logger, which makes basicConfig() a no-op
        # and swallows every debug message. Replace it.
        force=True,
    )
    if verbosity == 1:
        vollog.setLevel(logging.DEBUG)
        logging.getLogger("volatility3").setLevel(logging.INFO)


def human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024


# winnt.h memory constants used by the memory streams
PAGE_SIZE = 0x1000
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_PRIVATE = 0x20000
MEM_MAPPED = 0x40000
MEM_IMAGE = 0x1000000
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
# Last byte of x64 user space. Process layers also map the kernel half, which
# no VAD describes, so walking it is wasted work (~93% of all mappings).
USER_SPACE_END = 0x7FFF_FFFF_FFFF


class _SessionRequirements(interfaces.plugins.PluginInterface):
    """Placeholder automagic target: only a Windows kernel. Automagic stacks the
    memory layers, finds the kernel and loads its symbols to satisfy it."""

    @classmethod
    def get_requirements(cls) -> list[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", architectures=["Intel32", "Intel64"]
            )
        ]


class Session:
    """A context with the kernel already found. Automagic runs exactly once,
    in the constructor; nothing after that scans the image again."""

    CONFIG_PATH = "session"

    def __init__(self, image_path: str) -> None:
        # Init volatility
        framework.require_interface_version(2, 0, 0)
        # Load all plugins so automagic and plugin classes are available
        framework.import_files(volatility3.plugins, True)

        self.ctx = contexts.Context()
        # Tell LayerStacker where the memory snapshot is
        self.ctx.config["automagic.LayerStacker.single_location"] = (
            requirements.URIRequirement.location_from_file(image_path)
        )

        # Restrict automagic to Windows. Both helpers below work out the OS from
        # the *module path* of the class they're given (volatility3.plugins.windows.*).
        # _SessionRequirements lives in this script ("__main__"), so it matches no
        # OS: choose_automagic() would return every automagic (Linux/Mac symbol
        # finders included) and choose_os_stackers() crashes with IndexError.
        # PsList is only borrowed as a "this is a Windows plugin" marker; the
        # requirements automagic fills in are still _SessionRequirements'.
        #
        # 1. Only the Windows automagics.
        chosen = automagic.choose_automagic(
            automagic.available(self.ctx), pslist.PsList
        )
        # 2. Only the Windows stackers inside LayerStacker. Without this the Linux
        #    and Mac stackers each scan the whole image for kernel banners
        #    (~8s -> ~1.6s on a 2 GB dump). vol.py does the same in
        #    volatility3/cli/__init__.py; library users have to do it themselves.
        self.ctx.config["automagic.LayerStacker.stackers"] = stacker.choose_os_stackers(
            pslist.PsList
        )
        with live_progress(
            SpinnerColumn(),
            TextColumn("[bold]Finding the kernel[/]"),
            BarColumn(),
            TextColumn("{task.percentage:>5.1f}%"),
            TextColumn("[dim]{task.description}"),
        ) as progress:
            task = progress.add_task("", total=100)
            automagic.run(
                chosen,
                self.ctx,
                _SessionRequirements,
                self.CONFIG_PATH,
                lambda pct, desc: progress.update(
                    task, completed=pct, description=desc[:50]
                ),
            )

        # automagic.run stores its results under "<config path>.<ClassName>".
        session_path = f"{self.CONFIG_PATH}.{_SessionRequirements.__name__}"
        unsatisfied = _SessionRequirements.unsatisfied(self.ctx, session_path)
        if unsatisfied:
            raise RuntimeError(f"Could not find a Windows kernel: {list(unsatisfied)}")

        self._kernel_name: str = self.ctx.config[f"{session_path}.kernel"]

    @property
    def kernel_name(self) -> str:
        """Module name to pass to plugin classmethods (e.g. PsList.list_processes)."""
        return self._kernel_name

    @property
    def kernel(self) -> interfaces.context.ModuleInterface:
        return self.ctx.modules[self.kernel_name]

    def pop_shell(self, local_vars: dict[str, Any] | None = None) -> None:
        """Drop into an interactive Windows volshell on this session's context.

        Debugging aid: the shell sees the same layers, symbols and kernel as the
        session (ps(), dt(), db(), ... all work), plus `session` and anything in
        `local_vars`, e.g. ``session.pop_shell(locals())``. Volshell's own names
        win on a clash, so `self` in the shell is the Volshell instance.
        Returns when the shell exits.
        """
        # Volshell is a plugin: constructing it checks its requirements at its
        # config path. The Windows Volshell only needs `kernel`, so point it at
        # the session's kernel; no automagic runs.
        shell_path = f"{self.CONFIG_PATH}.volshell"
        self.ctx.config[f"{shell_path}.kernel"] = self.kernel_name
        shell = volshell_windows.Volshell(self.ctx, shell_path)
        paused = _live_progress
        if paused is not None:
            paused.stop()
        try:
            shell.run(additional_locals={"session": self, **(local_vars or {})})
        finally:
            if paused is not None:
                paused.start()


@dataclass(frozen=True)
class ImageState:
    """Per-image values shared by every process's minidump. Build once with
    ImageState.build(session) and hand the same instance to every builder."""

    protect_values: list[int]
    found_symbols: dict[str, dict[str, int]]
    # Length of one clock tick in 100ns units (156250 = 15.625ms on a default
    # timer). KTHREAD.KernelTime/UserTime count ticks; minidumps want 100ns.
    max_increment: int
    # CPU 0's nominal clock speed from the HARDWARE hive, or None if the hive
    # or key isn't readable. Goes into MINIDUMP_MISC_INFO_2's power info.
    cpu_mhz: int | None
    # Packed MINIDUMP_SYSTEM_INFO (OS version, CPU), identical for every process.
    # CSDVersionRva is left 0: each file has to point it at its own string.
    system_info: bytes
    # Object type index -> name ("File", "Key", ...) and the ObHeaderCookie the
    # type index is XORed with (Win10+; None on older builds). Both are kernel
    # globals, needed to name every handle's object type.
    handle_type_map: dict[int, str]
    handle_cookie: int | None

    @classmethod
    def build(
        cls, session: Session, config_path: str = "session.minidump"
    ) -> "ImageState":

        ntdll_wanted = ["RtlpUnloadEventTrace"]
        filter_modules = {
            "ntdll.dll": {pe_symbols.wanted_names_identifier: ntdll_wanted}
        }

        found = pe_symbols.PESymbols.addresses_for_process_symbols(
            session.ctx, config_path, session.kernel_name, symbols=filter_modules
        )

        protect_values = list(
            vadinfo.VadInfo.protect_values(
                session.ctx, session.kernel.layer_name, session.kernel.symbol_table_name
            )
        )

        # KeMaximumIncrement is a plain ULONG variable in ntoskrnl. The PDB gives
        # its address but no type, so read it with an explicit type rather than
        # object_from_symbol(). The symbol address is module-relative, which is
        # what kernel.object() expects by default.
        max_increment = int(
            session.kernel.object(
                object_type="unsigned long",
                offset=session.kernel.get_symbol("KeMaximumIncrement").address,
            )
        )

        return cls(
            protect_values=protect_values,
            found_symbols={module: dict(pairs) for module, pairs in found.items()},
            max_increment=max_increment,
            cpu_mhz=cls._read_cpu_mhz(session),
            system_info=cls._read_system_info(session),
            handle_type_map=handles.Handles.get_type_map(
                session.ctx, kernel_module_name=session.kernel_name
            ),
            handle_cookie=cls._read_handle_cookie(session),
        )

    @staticmethod
    def _read_handle_cookie(session: Session) -> int | None:
        cookie = handles.Handles.find_cookie(
            session.ctx, kernel_module_name=session.kernel_name
        )
        return int(cookie) if cookie is not None else None

    @staticmethod
    def _read_system_info(session: Session) -> bytes:
        """OS version from KUSER_SHARED_DATA, CPU identity from CPU 0's KPRCB."""
        VER_PLATFORM_WIN32_NT = 2

        kuser = info.Info.get_kuser_structure(session.ctx, session.kernel_name)
        kpcr, _ = next(kpcrs.KPCRs.list_kpcrs(session.ctx, session.kernel_name))
        prcb = kpcr.Prcb

        sys_info = MINIDUMP_SYSTEM_INFO()
        sys_info.ProcessorArchitecture = kuser.NativeProcessorArchitecture
        # Same encoding as SYSTEM_INFO: level = CPU family, revision = model << 8
        # | stepping, which is exactly how KPRCB.CpuStep is laid out.
        sys_info.ProcessorLevel = prcb.CpuType
        sys_info.ProcessorRevision = prcb.CpuStep
        sys_info.NumberOfProcessors = kuser.ActiveProcessorCount
        sys_info.ProductType = kuser.NtProductType
        sys_info.MajorVersion = kuser.NtMajorVersion
        sys_info.MinorVersion = kuser.NtMinorVersion
        # The top bits of NtBuildNumber can carry a checked/free build flag.
        sys_info.BuildNumber = kuser.NtBuildNumber & 0xFFFF
        sys_info.PlatformId = VER_PLATFORM_WIN32_NT
        sys_info.SuiteMask = kuser.SuiteMask

        # CPUID vendor string, e.g. "GenuineIntel", as three little-endian ULONGs.
        vendor = bytes(int(c) for c in prcb.VendorString)[:12].ljust(12, b"\0")
        for i in range(3):
            sys_info.Cpu.VendorId[i] = int.from_bytes(
                vendor[i * 4 : i * 4 + 4], "little"
            )

        return bytes(sys_info)

    @staticmethod
    def _read_cpu_mhz(session: Session) -> int | None:
        """HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0\\~MHz.

        HARDWARE is a volatile hive (rebuilt at every boot, never on disk), so
        it's only in memory, but it can still be partly paged out.
        """
        hives = hivelist.HiveList.list_hives(
            session.ctx,
            base_config_path=f"{session.CONFIG_PATH}.hivelist",
            kernel_module_name=session.kernel_name,
            filter_string="HARDWARE",
        )
        try:
            hw_hive = next(hives)
            cpu0 = hw_hive.get_key("DESCRIPTION\\SYSTEM\\CentralProcessor\\0")
            mhz = next(v for v in cpu0.get_values() if v.get_name() == "~MHz")
            return int(mhz.decode_data())
        except (StopIteration, KeyError, exceptions.InvalidAddressException) as e:
            vollog.debug(f"Unable to read CPU ~MHz from the HARDWARE hive: {e!r}")
            return None


class MinidumpBuilder:
    """Builds the minidump for one process. Holds the per-process state that the
    gather_* steps share, so it isn't passed around as arguments.

    Also lays out the output file. Data is appended to an in-memory buffer and
    _add() returns where it landed, so records are written *after* the data they
    point to and no RVA is ever computed by hand.
    """

    SIGNATURE = 0x504D444D  # "MDMP" little-endian
    VERSION = 0xA793  # 42899, MINIDUMP_VERSION
    DUMP_FLAGS = (
        MINIDUMP_TYPE.MiniDumpWithFullMemory.value
        | MINIDUMP_TYPE.MiniDumpWithHandleData.value
        | MINIDUMP_TYPE.MiniDumpWithUnloadedModules.value
        | MINIDUMP_TYPE.MiniDumpWithFullMemoryInfo.value
        | MINIDUMP_TYPE.MiniDumpWithThreadInfo.value
    )

    def __init__(
        self,
        session: Session,
        image: ImageState,
        proc: extensions.EPROCESS,
        on_step: Callable[[str], None] | None = None,
    ) -> None:
        self.session = session
        # Called with the name of each build step, for progress display.
        self._on_step = on_step or (lambda step: None)
        # What went into the dump, filled in by build() for the summary.
        self.stats: dict[str, int] = {}
        # The process's VADs sorted by start, loaded on first use.
        self._vads: list[extensions.MMVAD] | None = None
        self._vad_starts: list[int] = []
        self.image = image
        self.ctx = session.ctx
        self.kernel = session.kernel

        self.proc = proc
        self.proc_layer_name = proc.add_process_layer()
        self.proc_layer = self.ctx.layers[self.proc_layer_name]
        self.thread_list: list[extensions.ETHREAD] = list(
            proc.ThreadListHead.to_list(
                f"{self.kernel.symbol_table_name}{constants.BANG}_ETHREAD",
                "ThreadListEntry",
            )
        )

    def pop_shell(self, local_vars: dict[str, Any] | None = None) -> None:
        """Volshell with this builder's per-process state preloaded (`builder`,
        `proc`, `proc_layer_name`, `thread_list`, `image`). Call it from inside
        a gather_* step as ``self.pop_shell(locals())`` to inspect that step's
        variables too."""
        self.session.pop_shell(
            {
                "builder": self,
                "image": self.image,
                "proc": self.proc,
                "proc_layer_name": self.proc_layer_name,
                "thread_list": self.thread_list,
                **(local_vars or {}),
            }
        )

    def gather_thread_info(self) -> list[MINIDUMP_THREAD]:
        active_thread_list = [t for t in self.thread_list if t.ExitTime.QuadPart < 0]

        _t_thread_list = []

        for thread in active_thread_list:
            trap_frame = thread.Tcb.TrapFrame.dereference()
            cpu_ctx = CPU_CONTEXT()

            try:
                cpu_ctx.construct_cpu_context(trap_frame)
            except (
                exceptions.SwappedInvalidAddressException,
                exceptions.InvalidAddressException,
            ):
                vollog.debug(
                    f"Unable to grab KTRAP_FRAME for thread: {thread.Cid.UniqueThread}"
                )
                continue

            minidump_thread: MINIDUMP_THREAD = MINIDUMP_THREAD()

            minidump_thread.ThreadId = thread.Cid.UniqueThread
            minidump_thread.SuspendCount = thread.Tcb.SuspendCount
            minidump_thread.PriorityClass = 32
            minidump_thread.Priority = thread.Tcb.Priority
            minidump_thread.Teb = thread.Tcb.Teb
            minidump_thread.Stack.StartOfMemoryRange = cpu_ctx.Rsp
            minidump_thread.Stack.Memory.RVA = 0

            # Read Stack
            # StackBase = _TEB -> (NT_TIB + 8)
            # Instantiate _NT_TIB on proc layer  (_TEB exists in userspace)

            minidump_thread._cpu_ctx = bytes(cpu_ctx)
            minidump_thread._stack = self._read_stack(thread, cpu_ctx.Rsp)

            _t_thread_list.append(minidump_thread)

        return _t_thread_list

    def _read_stack(self, thread: extensions.ETHREAD, rsp: int) -> bytes:
        """The used part of the thread's user stack, Rsp up to TEB.NtTib.StackBase.

        If the TEB is paged out, the stack's VAD stands in for it (see
        _stack_from_vad()). Empty (the thread is still listed, just without
        stack memory) when there's no TEB or Rsp isn't inside the stack: a
        garbage Rsp must not turn into a multi-GB read.
        """
        teb = thread.Tcb.Teb
        if not teb:
            return b""
        try:
            nt_tib = self.ctx.object(
                object_type=f"{self.kernel.symbol_table_name}{constants.BANG}_NT_TIB",
                layer_name=self.proc_layer_name,
                offset=teb,
            )
            stack_base, stack_limit = int(nt_tib.StackBase), int(nt_tib.StackLimit)
        except exceptions.InvalidAddressException:
            return self._stack_from_vad(thread, rsp)
        if not stack_limit <= rsp < stack_base:
            vollog.debug(
                f"Thread {thread.Cid.UniqueThread}: Rsp {rsp:#x} outside its stack "
                f"[{stack_limit:#x}, {stack_base:#x})"
            )
            return b""
        # pad: paged-out stack pages come back as zeros instead of failing
        return self.proc_layer.read(rsp, stack_base - rsp, pad=True)

    def _stack_from_vad(self, thread: extensions.ETHREAD, rsp: int) -> bytes:
        """Stack read without the TEB: Rsp up to the end of the VAD holding it.

        A thread's stack is its own private VAD, and StackBase is that VAD's end
        (true for every thread with a readable TEB in testing). Only private
        VADs are trusted, capped at MAX_STACK, in case Rsp points elsewhere.
        """
        MAX_STACK = 64 * 1024 * 1024
        tid = thread.Cid.UniqueThread
        if self._vads is None:
            self._vads = sorted(
                self.proc.get_vad_root().traverse(), key=lambda v: v.get_start()
            )
            self._vad_starts = [v.get_start() for v in self._vads]
        i = bisect.bisect_right(self._vad_starts, rsp) - 1
        vad = self._vads[i] if i >= 0 else None
        if vad is None or not vad.get_start() <= rsp <= vad.get_end():
            vollog.debug(f"TEB of thread {tid} unreadable and Rsp {rsp:#x} is in no VAD")
            return b""
        stack_base = vad.get_end() + 1
        if vad.has_member("Subsection") or stack_base - rsp > MAX_STACK:
            vollog.debug(
                f"TEB of thread {tid} unreadable and Rsp {rsp:#x}'s VAD doesn't "
                "look like a stack"
            )
            return b""
        vollog.debug(f"TEB of thread {tid} unreadable; stack taken from its VAD")
        return self.proc_layer.read(rsp, stack_base - rsp, pad=True)

    @staticmethod
    def thread_affinity(thread: extensions.ETHREAD) -> int:
        """64-bit affinity mask of a thread, across Windows versions.

        KTHREAD.Affinity is a _GROUP_AFFINITY held inline up to Windows 10
        (Mask is the bitmask) and a *pointer* to _KAFFINITY_EX from Windows 11
        21H2 (one ULONGLONG per processor group in Bitmap[]; Volatility follows
        the pointer on attribute access). Returns 0 if it can't be read.
        """
        affinity = thread.Tcb.Affinity
        try:
            if affinity.has_member("Mask"):  # Win7 .. Win10: _GROUP_AFFINITY
                return int(affinity.Mask)
            # Win11+: _KAFFINITY_EX*; the thread's own group is AffinityPrimaryGroup
            return int(affinity.Bitmap[thread.Tcb.AffinityPrimaryGroup])
        except (AttributeError, exceptions.InvalidAddressException):
            return 0

    def gather_thread_info_list(self) -> bytes:
        out = b""

        minidump_thread_info_list = MINIDUMP_THREAD_INFO_LIST()

        minidump_thread_info_list.SizeOfHeader = sizeof(MINIDUMP_THREAD_INFO_LIST)
        minidump_thread_info_list.SizeOfEntry = sizeof(MINIDUMP_THREAD_INFO)
        minidump_thread_info_list.NumberOfEntries = len(self.thread_list)

        out += bytes(minidump_thread_info_list)

        for thread in self.thread_list:
            thread_info = MINIDUMP_THREAD_INFO()
            thread_info.ThreadId = thread.Cid.UniqueThread
            # Thread has exited: MINIDUMP_THREAD_INFO_EXITED_THREAD
            thread_info.DumpFlags = 0x4 if thread.ExitTime.QuadPart > 0 else 0
            # S_OK = 0x0
            thread_info.DumpError = 0
            # WinDbg report 259 for exit status -> thread is being debugged
            thread_info.ExitStatus = thread.ExitStatus
            thread_info.CreateTime = thread.CreateTime.QuadPart
            # ExitTime shares its bytes with KeyedWaitChain (list pointers) while
            # the thread runs; only a positive value is a real exit time.
            thread_info.ExitTime = max(thread.ExitTime.QuadPart, 0)
            # KTHREAD counts clock ticks; MINIDUMP_THREAD_INFO wants 100ns units.
            thread_info.KernelTime = thread.Tcb.KernelTime * self.image.max_increment
            thread_info.UserTime = thread.Tcb.UserTime * self.image.max_increment
            # StartAddress is ntdll!RtlUserThreadStart for every user thread;
            # Win32StartAddress is the function passed to CreateThread, which is
            # what WinDbg shows.
            thread_info.StartAddress = thread.Win32StartAddress
            thread_info.Affinity = self.thread_affinity(thread)

            out += bytes(thread_info)

        return out

    def gather_modules(self) -> list[MINIDUMP_MODULE]:
        IMAGE_DIRECTORY_ENTRY_DEBUG = 6
        IMAGE_DEBUG_TYPE_CODEVIEW = 2
        st = f"{self.kernel.symbol_table_name}{constants.BANG}"
        debug_dir_size = self.ctx.symbol_space.get_type(
            f"{st}_IMAGE_DEBUG_DIRECTORY"
        ).size

        _module_list: list[MINIDUMP_MODULE] = []
        # A module is mapped by an image VAD starting at DllBase; its file name
        # is a last resort when the loader's name strings are paged out.
        vads_by_start = {v.get_start(): v for v in self.proc.get_vad_root().traverse()}

        for module in self.proc.load_order_modules():
            minidump_module = MINIDUMP_MODULE()

            minidump_module.BaseOfImage = module.DllBase
            minidump_module.SizeOfImage = module.SizeOfImage
            minidump_module.TimeDateStamp = module.TimeDateStamp

            # The name strings live in user memory and may be paged out; fall back
            # to the short name, then the mapped file's name (kernel memory, so
            # almost always readable), then a placeholder, rather than dropping
            # the module.
            module_name = None
            for name_field in ("FullDllName", "BaseDllName"):
                try:
                    module_name = getattr(module, name_field).get_string()
                    break
                except exceptions.InvalidAddressException:
                    continue
            if module_name is None:
                module_name = self._vad_file_name(vads_by_start.get(int(module.DllBase)))
            if module_name is None:
                module_name = f"<unreadable module at {module.DllBase:#x}>"
            minidump_module._module_name = create_minidump_string(module_name)

            # Everything below lives in the module's PE image, which may be paged
            # out. On failure the module is still listed, just without CheckSum /
            # CodeView, so debuggers still see it loaded at the right address.
            try:
                dos_hdr = module.DllBase.dereference().cast(f"{st}_IMAGE_DOS_HEADER")
                nt_hdr = self.ctx.object(
                    object_type=f"{st}_IMAGE_NT_HEADERS64",
                    layer_name=self.proc_layer_name,
                    offset=module.DllBase + dos_hdr.e_lfanew,
                )
                # Not in _LDR_DATA_TABLE_ENTRY on Win10 19041; the PE header is
                # the authoritative source anyway.
                minidump_module.CheckSum = nt_hdr.OptionalHeader.CheckSum

                debug_dir = nt_hdr.OptionalHeader.DataDirectory[
                    IMAGE_DIRECTORY_ENTRY_DEBUG
                ]
                # The debug directory is an array; CodeView isn't always entry 0.
                for i in range(
                    debug_dir.Size // debug_dir_size if debug_dir.VirtualAddress else 0
                ):
                    dbg_entry = self.ctx.object(
                        object_type=f"{st}_IMAGE_DEBUG_DIRECTORY",
                        layer_name=self.proc_layer_name,
                        offset=module.DllBase
                        + debug_dir.VirtualAddress
                        + i * debug_dir_size,
                    )
                    if dbg_entry.Type == IMAGE_DEBUG_TYPE_CODEVIEW:
                        minidump_module._code_view = self.proc_layer.read(
                            offset=module.DllBase + dbg_entry.AddressOfRawData,
                            length=dbg_entry.SizeOfData,
                        )
                        break
            except exceptions.InvalidAddressException:
                vollog.debug(
                    f"Unable to read PE headers / CodeView for module {module_name}"
                )

            _module_list.append(minidump_module)

        return _module_list

    @staticmethod
    def _vad_file_name(vad: extensions.MMVAD | None) -> str | None:
        """Name of the file a VAD maps, e.g. \\Windows\\System32\\ntdll.dll
        (no drive letter), or None."""
        if vad is None:
            return None
        try:
            name = vad.get_file_name()
        except exceptions.InvalidAddressException:
            return None
        # Not-a-file VADs return a renderers.NotApplicableValue, not a str.
        return name if isinstance(name, str) and name else None

    def gather_unloaded_modules(self) -> list[MINIDUMP_UNLOADED_MODULE]:
        RTL_UNLOAD_EVENT_TRACE_NUMBER = 64

        # This can also be achieved by reading the first asm instruction at symbol `RtlGetUnloadEventTrace`
        # 0000000000000000 488D0509390700                  LEA RAX,[0000000000073910]
        # 0000000000000007 C3                              RET

        # RAX is the (relative) offset for the `RtlpUnloadEventTrace` Array
        # https://learn.microsoft.com/en-us/windows/win32/devnotes/rtlgetunloadeventtrace?redirectedfrom=MSDN#remarks
        # However we can find the Array symbol directly through PDB

        # typedef struct _RTL_UNLOAD_EVENT_TRACE {
        #     PVOID BaseAddress;   // Base address of dll
        #     SIZE_T SizeOfImage;  // Size of image
        #     ULONG Sequence;      // Sequence number for this event
        #     ULONG TimeDateStamp; // Time and date of image
        #     ULONG CheckSum;      // Image checksum
        #     WCHAR ImageName[32]; // Image name
        # } RTL_UNLOAD_EVENT_TRACE, *PRTL_UNLOAD_EVENT_TRACE;

        # Iterating over 0x68 byte increments due to padding(?)
        # From ufrisk's memprocfs

        window_size = 0x68

        trace_address = self.image.found_symbols.get("ntdll.dll", {}).get(
            "RtlpUnloadEventTrace"
        )
        if trace_address is None:
            vollog.debug("RtlpUnloadEventTrace not resolved; no unloaded modules")
            return []
        try:
            event_array = self.proc_layer.read(
                trace_address, RTL_UNLOAD_EVENT_TRACE_NUMBER * window_size
            )
        except exceptions.InvalidAddressException:
            vollog.debug("RtlpUnloadEventTrace array is paged out; no unloaded modules")
            return []

        _unloaded_modules: list[MINIDUMP_UNLOADED_MODULE] = []

        for i in range(0, len(event_array), window_size):
            event_trace = event_array[i : i + window_size]

            base_addr, size_of_image, _, timedate_stamp, checksum, image_name, _ = (
                struct.unpack("QQIII64s12s", event_trace)
            )

            if base_addr == 0 or size_of_image == 0 or size_of_image > 0x1000_0000:
                break

            unloaded_module = MINIDUMP_UNLOADED_MODULE()
            unloaded_module.BaseOfImage = base_addr
            unloaded_module.SizeOfImage = size_of_image
            unloaded_module.Checksum = checksum
            unloaded_module.TimeDateStamp = timedate_stamp
            # ImageName is a fixed WCHAR[32]: cut at the first NUL so the padding
            # doesn't end up inside the MINIDUMP_STRING.
            unloaded_module._module_name = create_minidump_string(
                image_name.decode("utf-16le", errors="replace").split("\x00", 1)[0]
            )

            _unloaded_modules.append(unloaded_module)

        return _unloaded_modules

    def _process_cpu_ticks(self) -> tuple[int, int]:
        """(user, kernel) CPU time of the whole process, in clock ticks.

        KPROCESS.UserTime/KernelTime only hold the time of threads that have
        already exited: a thread's time is added to them when it leaves
        KPROCESS.ThreadListHead. Like GetProcessTimes(), add the threads still
        on that list. (EPROCESS.ThreadListHead also keeps exited threads until
        they're freed, so summing it would count those twice.)
        """
        user, kernel = int(self.proc.Pcb.UserTime), int(self.proc.Pcb.KernelTime)
        try:
            for kthread in self.proc.Pcb.ThreadListHead.to_list(
                f"{self.kernel.symbol_table_name}{constants.BANG}_KTHREAD",
                "ThreadListEntry",
            ):
                user += int(kthread.UserTime)
                kernel += int(kthread.KernelTime)
        except exceptions.InvalidAddressException:
            vollog.debug("KPROCESS thread list unreadable; process times exclude live threads")
        return user, kernel

    def gather_misc_info(self) -> bytes:
        MINIDUMP_MISC1_PROCESS_ID = 0x00000001
        MINIDUMP_MISC1_PROCESS_TIMES = 0x00000002
        MINIDUMP_MISC1_PROCESSOR_POWER_INFO = 0x00000004
        # FILETIME (100ns since 1601-01-01) of the Unix epoch
        UNIX_EPOCH_AS_FILETIME = 116444736000000000

        minidump_misc_info_2 = MINIDUMP_MISC_INFO_2()

        minidump_misc_info_2.SizeOfInfo = sizeof(MINIDUMP_MISC_INFO_2)
        minidump_misc_info_2.Flags1 = (
            MINIDUMP_MISC1_PROCESS_ID | MINIDUMP_MISC1_PROCESS_TIMES
        )
        minidump_misc_info_2.ProcessId = self.proc.UniqueProcessId
        # The three process times are whole seconds: create time as a time_t,
        # user/kernel time as durations. KPROCESS counts clock ticks.
        minidump_misc_info_2.ProcessCreateTime = (
            self.proc.CreateTime.QuadPart - UNIX_EPOCH_AS_FILETIME
        ) // 10_000_000
        user_ticks, kernel_ticks = self._process_cpu_ticks()
        minidump_misc_info_2.ProcessUserTime = (
            user_ticks * self.image.max_increment // 10_000_000
        )
        minidump_misc_info_2.ProcessKernelTime = (
            kernel_ticks * self.image.max_increment // 10_000_000
        )

        if self.image.cpu_mhz is not None:
            # Only the nominal speed is known, so it fills all three fields.
            minidump_misc_info_2.Flags1 |= MINIDUMP_MISC1_PROCESSOR_POWER_INFO
            minidump_misc_info_2.ProcessorMaxMhz = self.image.cpu_mhz
            minidump_misc_info_2.ProcessorCurrentMhz = self.image.cpu_mhz
            minidump_misc_info_2.ProcessorMhzLimit = self.image.cpu_mhz

        return bytes(minidump_misc_info_2)

    def gather_handle_data(self) -> list[MINIDUMP_HANDLE_DESCRIPTOR]:
        _handles: list[MINIDUMP_HANDLE_DESCRIPTOR] = []

        for ent in handles.Handles.handles(
            self.ctx, self.session.kernel_name, self.proc.ObjectTable
        ):
            try:
                obj_type = ent.get_object_type(
                    self.image.handle_type_map, self.image.handle_cookie
                )
                if obj_type is None:
                    continue

                if obj_type == "File":
                    item = ent.Body.cast("_FILE_OBJECT")
                    obj_name = item.file_name_with_device()
                elif obj_type == "Process":
                    item = ent.Body.cast("_EPROCESS")
                    obj_name = utility.array_to_string(item.ImageFileName)
                elif obj_type == "Thread":
                    item = ent.Body.cast("_ETHREAD")
                    obj_name = f"Tid {item.Cid.UniqueThread}"
                elif obj_type == "Key":
                    item = ent.Body.cast("_CM_KEY_BODY")
                    obj_name = item.get_full_key_name()
                else:
                    try:
                        obj_name = ent.NameInfo.Name.String
                    except (ValueError, exceptions.InvalidAddressException):
                        obj_name = None
            except exceptions.InvalidAddressException:
                vollog.debug(f"Cannot access _OBJECT_HEADER at {ent.vol.offset:#x}")
                continue

            handle_descriptor = MINIDUMP_HANDLE_DESCRIPTOR()
            handle_descriptor.Handle = int(ent.HandleValue)
            handle_descriptor._type_name = create_minidump_string(obj_type)
            handle_descriptor._object_name = (
                create_minidump_string(obj_name) if obj_name is not None else b""
            )
            # Handle attributes (OBJ_INHERIT, OBJ_PROTECT_CLOSE, audit) are bits
            # of the _HANDLE_TABLE_ENTRY, which Handles.handles() doesn't keep:
            # it yields the object header. _OBJECT_HEADER.ObjectCreateInfo is a
            # pointer (or quota block once the object exists), not attributes,
            # so leave 0 rather than write its low bits.
            handle_descriptor.Attributes = 0
            handle_descriptor.GrantedAccess = ent.GrantedAccess
            handle_descriptor.HandleCount = ent.HandleCount
            handle_descriptor.PointerCount = ent.PointerCount

            _handles.append(handle_descriptor)
        return _handles

    def _resident_pages(self) -> tuple[list[int], list[int]]:
        """Start address and Protect (PAGE_*) of every user-space page in RAM,
        sorted by address."""
        NX_BIT = 1 << 63
        RW_BIT = 1 << 1

        pages: list[tuple[int, int]] = []
        for chunk_start, chunk_size, *_ in self.proc_layer.mapping(
            0, USER_SPACE_END, ignore_errors=True
        ):
            # mapping() joins neighbouring pages into one chunk even when their
            # protections differ, so every page's own PTE is checked.
            for va in range(chunk_start, chunk_start + chunk_size, PAGE_SIZE):
                pte = self.proc_layer._translate_entry(va)[0]
                writable = bool(pte & RW_BIT)
                if pte & NX_BIT:
                    protect = PAGE_READWRITE if writable else PAGE_READONLY
                else:
                    protect = PAGE_EXECUTE_READWRITE if writable else PAGE_EXECUTE_READ
                pages.append((va, protect))
        pages.sort()
        return [va for va, _ in pages], [protect for _, protect in pages]

    @staticmethod
    def _vad_memory_type(vad: extensions.MMVAD) -> int:
        """MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE. Only section views have a
        Subsection; the section's ControlArea says whether it's an image.
        Pagefile-backed sections (shared memory) are MEM_MAPPED too."""
        if not vad.has_member("Subsection"):
            return MEM_PRIVATE
        try:
            if vad.Subsection.ControlArea.u.Flags.Image:
                return MEM_IMAGE
        except exceptions.InvalidAddressException:
            vollog.debug(f"ControlArea of VAD {vad.get_start():#x} unreadable")
        return MEM_MAPPED

    @staticmethod
    def _vad_fully_committed(vad: extensions.MMVAD) -> bool:
        """Section views are committed as a whole; private VADs only if they
        were allocated with MEM_COMMIT in one go (VadFlags1.MemCommit)."""
        if vad.has_member("Subsection"):
            return True
        core = vad.Core if vad.has_member("Core") else vad
        try:
            return bool(core.u1.VadFlags1.MemCommit)
        except AttributeError:
            return False

    def gather_memory(self) -> list[MINIDUMP_MEMORY_INFO]:
        """MINIDUMP_MEMORY_INFO regions covering every VAD, sorted by address.

        Each VAD is cut into runs of in-RAM pages with the same Protect
        (``_resident = True``: their bytes go into Memory64List) and the gaps
        between them (``_resident = False``: listed, no data). Regions never
        cross a VAD, so AllocationBase is always right.

        A gap is paged out or never committed. Telling those apart needs a PTE
        walk, so gaps are MEM_COMMIT when the whole VAD is known to be committed
        and MEM_RESERVE otherwise (a paged-out heap page shows as reserved).
        Bytes are not read here: _finish() reads them while writing the file.
        """
        page_starts, page_protects = self._resident_pages()
        vads = sorted(self.proc.get_vad_root().traverse(), key=lambda v: v.get_start())

        regions: list[MINIDUMP_MEMORY_INFO] = []
        for vad in vads:
            vad_start, vad_end = vad.get_start(), vad.get_end() + 1  # end exclusive
            try:
                # VAD.Protection indexes MmProtectToValue (PAGE_* flags). Out of
                # range means a corrupt VAD: 0, as VadInfo.get_protection() does.
                alloc_protect = self.image.protect_values[vad.Protection]
            except IndexError:
                alloc_protect = 0
            mem_type = self._vad_memory_type(vad)
            gap_committed = self._vad_fully_committed(vad)

            def add(base: int, size: int, protect: int, state: int, resident: bool):
                info = MINIDUMP_MEMORY_INFO(
                    BaseAddress=base,
                    AllocationBase=vad_start,
                    AllocationProtect=alloc_protect,
                    RegionSize=size,
                    State=state,
                    Protect=protect,
                    Type=mem_type,
                )
                info._resident = resident
                regions.append(info)

            def add_gap(base: int, end: int):
                if gap_committed:
                    add(base, end - base, alloc_protect, MEM_COMMIT, False)
                else:  # Protect is undefined for reserved memory
                    add(base, end - base, 0, MEM_RESERVE, False)

            cursor = vad_start
            i = bisect.bisect_left(page_starts, vad_start)
            last = bisect.bisect_left(page_starts, vad_end)
            while i < last:
                run_start, protect = page_starts[i], page_protects[i]
                j = i + 1
                while (
                    j < last
                    and page_starts[j] == page_starts[j - 1] + PAGE_SIZE
                    and page_protects[j] == protect
                ):
                    j += 1
                run_end = page_starts[j - 1] + PAGE_SIZE
                if run_start > cursor:
                    add_gap(cursor, run_start)
                add(run_start, run_end - run_start, protect, MEM_COMMIT, True)
                cursor, i = run_end, j
            if cursor < vad_end:
                add_gap(cursor, vad_end)

        return regions

    # ------------------------------------------------------------------ writer

    def _reset_output(self) -> None:
        # Room for the header, which is filled in last by _finish().
        self._buf = bytearray(ctypes.sizeof(MINIDUMP_HEADER))
        self._streams: list[MINIDUMP_DIRECTORY] = []
        # Memory64List's ranges (address, size), written after everything else
        # straight from the image, see _finish().
        self._tail: list[tuple[int, int]] = []
        self._tail_rva_offset: int | None = None

    def _add(self, data: bytes, align: int = 4) -> MINIDUMP_LOCATION_DESCRIPTOR:
        """Append data (padded to `align`) and return its location. Every RVA
        comes from here, except Memory64List's BaseRva (see _finish())."""
        self._buf += b"\0" * (-len(self._buf) % align)
        location = MINIDUMP_LOCATION_DESCRIPTOR(DataSize=len(data), RVA=len(self._buf))
        self._buf += data
        return location

    def _add_stream(self, stream_type: STREAM_TYPE, data: bytes) -> None:
        """Append a stream and record it for the stream directory."""
        self._streams.append(
            MINIDUMP_DIRECTORY(StreamType=stream_type.value, Location=self._add(data))
        )

    def _finish(self, out: BinaryIO) -> int:
        """Append the stream directory, fill in the header and write the file
        to `out`. Returns the number of bytes written."""
        # Memory64List data is copied from the image in pieces of this size, so
        # a process's memory is never held in RAM all at once.
        COPY_CHUNK = 16 * 1024 * 1024

        directory = self._add(b"".join(bytes(d) for d in self._streams))
        header = MINIDUMP_HEADER(
            Signature=self.SIGNATURE,
            Version=self.VERSION,
            NumberOfStreams=len(self._streams),
            StreamDirectoryRva=directory.RVA,
            Flags=self.DUMP_FLAGS,
        )
        self._buf[: ctypes.sizeof(header)] = bytes(header)

        # The tail (Memory64List's memory) is addressed by a 64-bit BaseRva, the
        # rest of the file by 32-bit RVAs. Putting it last keeps every 32-bit
        # RVA, the directory's included, small however much memory follows.
        if self._tail_rva_offset is not None:
            off = self._tail_rva_offset
            self._buf[off : off + 8] = len(self._buf).to_bytes(8, "little")

        written = out.write(self._buf)
        for address, size in self._tail:
            for chunk in range(address, address + size, COPY_CHUNK):
                length = min(COPY_CHUNK, address + size - chunk)
                # pad: must write exactly DataSize bytes per range, whatever happens
                written += out.write(self.proc_layer.read(chunk, length, pad=True))
        return written

    # ------------------------------------------------------------------ streams

    def _write_thread_list(self) -> None:
        threads = self.gather_thread_info()
        self.stats["threads"] = len(threads)
        for thread in threads:
            # Stack and context first, so the thread records can point at them.
            thread.Stack.Memory = self._add(thread._stack)
            thread.ThreadContext = self._add(thread._cpu_ctx, align=16)

        # MINIDUMP_THREAD_LIST: ULONG32 NumberOfThreads; MINIDUMP_THREAD Threads[];
        self._add_stream(
            STREAM_TYPE.ThreadListStream,
            len(threads).to_bytes(4, "little") + b"".join(bytes(t) for t in threads),
        )

    def _write_thread_info_list(self) -> None:
        # Fixed-size records only (MINIDUMP_THREAD_INFO_LIST header + entries),
        # nothing variable-length to _add() first.
        self._add_stream(
            STREAM_TYPE.ThreadInfoListStream, self.gather_thread_info_list()
        )

    def _write_module_list(self) -> None:
        modules = self.gather_modules()
        self.stats["modules"] = len(modules)
        for module in modules:
            # Name and CodeView record first, so the module records can point at them.
            module.ModuleNameRva = self._add(module._module_name).RVA
            if module._code_view:
                module.CvRecord = self._add(module._code_view)
            # else: CvRecord stays {0, 0}, which means "no record"

        # MINIDUMP_MODULE_LIST: ULONG32 NumberOfModules; MINIDUMP_MODULE Modules[];
        self._add_stream(
            STREAM_TYPE.ModuleListStream,
            len(modules).to_bytes(4, "little") + b"".join(bytes(m) for m in modules),
        )

    def _write_unloaded_module_list(self) -> None:
        unloaded = self.gather_unloaded_modules()
        for module in unloaded:
            # Names first, so the records can point at them.
            module.ModuleNameRVA = self._add(module._module_name).RVA

        header = MINIDUMP_UNLOADED_MODULE_LIST(
            SizeOfHeader=ctypes.sizeof(MINIDUMP_UNLOADED_MODULE_LIST),
            SizeOfEntry=ctypes.sizeof(MINIDUMP_UNLOADED_MODULE),
            NumberOfEntries=len(unloaded),
        )
        self._add_stream(
            STREAM_TYPE.UnloadedModuleListStream,
            bytes(header) + b"".join(bytes(m) for m in unloaded),
        )

    def _write_misc_info(self) -> None:
        # A single fixed-size MINIDUMP_MISC_INFO_2; SizeOfInfo tells readers
        # which MISC_INFO version it is.
        self._add_stream(STREAM_TYPE.MiscInfoStream, self.gather_misc_info())

    def _write_system_info(self) -> None:
        sys_info = MINIDUMP_SYSTEM_INFO.from_buffer_copy(self.image.system_info)
        # Service pack string ("" since Windows 10). Readers always follow this
        # RVA, so it must point at a real MINIDUMP_STRING, even an empty one.
        sys_info.CSDVersionRva = self._add(create_minidump_string("")).RVA
        self._add_stream(STREAM_TYPE.SystemInfoStream, bytes(sys_info))

    def _write_handle_data(self) -> None:
        descriptors = self.gather_handle_data()
        self.stats["handles"] = len(descriptors)
        for handle in descriptors:
            # Strings first, so the descriptors can point at them. An RVA of 0
            # means "no name", so only unnamed handles keep ObjectNameRva = 0.
            handle.TypeNameRva = self._add(handle._type_name).RVA
            if handle._object_name:
                handle.ObjectNameRva = self._add(handle._object_name).RVA

        header = MINIDUMP_HANDLE_DATA_STREAM(
            SizeOfHeader=ctypes.sizeof(MINIDUMP_HANDLE_DATA_STREAM),
            SizeOfDescriptor=ctypes.sizeof(MINIDUMP_HANDLE_DESCRIPTOR),
            NumberOfDescriptors=len(descriptors),
        )
        self._add_stream(
            STREAM_TYPE.HandleDataStream,
            bytes(header) + b"".join(bytes(h) for h in descriptors),
        )

    def _write_memory_lists(self) -> None:
        """MemoryInfoList (what each region is) and Memory64List (its bytes),
        from one gather_memory() pass."""
        regions = self.gather_memory()

        # MINIDUMP_MEMORY_INFO_LIST header + one MINIDUMP_MEMORY_INFO per region.
        info_header = MINIDUMP_MEMORY_INFO_LIST(
            SizeOfHeader=ctypes.sizeof(MINIDUMP_MEMORY_INFO_LIST),
            SizeOfEntry=ctypes.sizeof(MINIDUMP_MEMORY_INFO),
            NumberOfEntries=len(regions),
        )
        self._add_stream(
            STREAM_TYPE.MemoryInfoListStream,
            bytes(info_header) + b"".join(bytes(r) for r in regions),
        )

        # MINIDUMP_MEMORY64_LIST: ULONG64 NumberOfMemoryRanges; RVA64 BaseRva;
        # MINIDUMP_MEMORY_DESCRIPTOR64 MemoryRanges[]. The data has no per-range
        # RVA: range i starts where range i-1 ended, all from BaseRva on.
        with_data = [r for r in regions if r._resident]
        self.stats["regions"] = len(regions)
        self.stats["memory"] = sum(r.RegionSize for r in with_data)
        descriptors = [
            MINIDUMP_MEMORY_DESCRIPTOR64(
                StartOfMemoryRange=r.BaseAddress, DataSize=r.RegionSize
            )
            for r in with_data
        ]
        location = self._add(
            len(descriptors).to_bytes(8, "little")
            + (0).to_bytes(8, "little")  # BaseRva, filled in by _finish()
            + b"".join(bytes(d) for d in descriptors),
            align=8,
        )
        self._streams.append(
            MINIDUMP_DIRECTORY(
                StreamType=STREAM_TYPE.Memory64ListStream.value, Location=location
            )
        )
        self._tail_rva_offset = location.RVA + 8
        self._tail = [(r.BaseAddress, r.RegionSize) for r in with_data]

    def build(self, out: BinaryIO) -> int:
        """Write the complete minidump file for this process to `out` (a file
        opened "wb"). Returns its size."""
        self._reset_output()  # build() can be called more than once

        steps = [
            ("threads", self._write_thread_list),
            ("thread info", self._write_thread_info_list),
            ("modules", self._write_module_list),
            ("unloaded modules", self._write_unloaded_module_list),
            ("misc info", self._write_misc_info),
            ("system info", self._write_system_info),
            ("handles", self._write_handle_data),
            ("memory map", self._write_memory_lists),
        ]
        for name, write in steps:
            self._on_step(name)
            write()

        self._on_step("writing memory")
        return self._finish(out)


def go(session: Session, pids: list[int], out_dir: str = ".") -> None:
    with console.status("[bold]Reading image-wide state[/]"):
        # Image-wide state: computed once, shared by every process's builder.
        image = ImageState.build(session)

    pid_filter = pslist.PsList.create_pid_filter(pids)
    procs = list(
        pslist.PsList.list_processes(
            session.ctx, session.kernel_name, filter_func=pid_filter
        )
    )

    summary = Table(title="Minidumps", title_justify="left", header_style="bold")
    for column in ("PID", "Process", "Threads", "Modules", "Handles", "Regions"):
        summary.add_column(column, justify="left" if column == "Process" else "right")
    summary.add_column("In RAM", justify="right")
    summary.add_column("File", justify="right")
    summary.add_column("Time", justify="right")
    summary.add_column("Result")

    found: set[int] = set()
    with live_progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
    ) as progress:
        overall = progress.add_task("", total=len(procs))
        for proc in procs:
            pid = int(proc.UniqueProcessId)
            found.add(pid)
            name = utility.array_to_string(proc.ImageFileName)
            out_path = os.path.join(out_dir, f"pid.{pid}.dmp")
            label = f"[bold]{pid}[/] {name}"

            def on_step(step: str) -> None:
                progress.update(overall, description=f"{label} [dim]{step}[/]")

            started = time.monotonic()
            builder = None
            # One unreadable process must not cost the others their dumps.
            try:
                builder = MinidumpBuilder(session, image, proc, on_step=on_step)
                with open(out_path, "wb") as f:
                    size = builder.build(f)
            except Exception as e:
                vollog.debug(f"Building the minidump of PID {pid} failed", exc_info=True)
                # Don't leave a truncated dump behind.
                if os.path.exists(out_path):
                    os.remove(out_path)
                console.print(f"[red]✗[/] {label}: [red]{e!r}[/]")
                summary.add_row(
                    str(pid), name, *[""] * 6, f"{time.monotonic() - started:.1f}s",
                    "[red]failed[/]",
                )
            else:
                stats = builder.stats
                console.print(f"[green]✓[/] {label} → {out_path} ({human_size(size)})")
                summary.add_row(
                    str(pid),
                    name,
                    str(stats["threads"]),
                    str(stats["modules"]),
                    str(stats["handles"]),
                    str(stats["regions"]),
                    human_size(stats["memory"]),
                    human_size(size),
                    f"{time.monotonic() - started:.1f}s",
                    # Same directory for every row (-o), so the name is enough.
                    f"[green]{os.path.basename(out_path)}[/]",
                )
            progress.advance(overall)

    for pid in sorted(set(pids) - found):
        console.print(f"[yellow]![/] [bold]{pid}[/]: no such process in the image")
        summary.add_row(str(pid), "", *[""] * 7, "[yellow]not found[/]")

    out_console.print(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-f", "--file", required=True, help="Memory snapshot")
    parser.add_argument(
        "-p", "--pid", required=True, nargs="+", type=int, help="List of PIDs"
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default=".",
        help="Directory for the pid.<pid>.dmp files, created if missing "
        "(default: current directory)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="-v: explain skipped data; -vv: Volatility's debug output too",
    )
    args = parser.parse_args()

    setup_logging(args.verbose)
    # Fail before the (slow) kernel search, not after it.
    os.makedirs(args.output_dir, exist_ok=True)

    session = Session(args.file)

    go(session, args.pid, args.output_dir)


if __name__ == "__main__":
    main()
