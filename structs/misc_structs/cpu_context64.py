import ctypes

# ContextFlags values for an AMD64 CONTEXT (winnt.h)
CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = CONTEXT_AMD64 | 0x01  # SegSs, Rsp, SegCs, Rip, EFlags
CONTEXT_INTEGER = CONTEXT_AMD64 | 0x02  # Rax..R15
CONTEXT_SEGMENTS = CONTEXT_AMD64 | 0x04  # SegDs, SegEs, SegFs, SegGs
CONTEXT_FLOATING_POINT = CONTEXT_AMD64 | 0x08  # MxCsr, Xmm0..Xmm15
CONTEXT_DEBUG_REGISTERS = CONTEXT_AMD64 | 0x10  # Dr0..Dr7
CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT


class M128A(ctypes.LittleEndianStructure):
    _fields_ = [("Low", ctypes.c_uint64), ("High", ctypes.c_longlong)]


class CPU_CONTEXT(ctypes.LittleEndianStructure):
    """AMD64 CONTEXT (winnt.h), 0x4D0 = 1232 bytes.

    Not a minidump struct: it uses natural alignment, not pshpack4.
    """

    _fields_ = [
        ("P1Home", ctypes.c_uint64),
        ("P2Home", ctypes.c_uint64),
        ("P3Home", ctypes.c_uint64),
        ("P4Home", ctypes.c_uint64),
        ("P5Home", ctypes.c_uint64),
        ("P6Home", ctypes.c_uint64),
        ("ContextFlags", ctypes.c_uint32),
        ("MxCsr", ctypes.c_uint32),
        ("SegCs", ctypes.c_ushort),
        ("SegDs", ctypes.c_ushort),
        ("SegEs", ctypes.c_ushort),
        ("SegFs", ctypes.c_ushort),
        ("SegGs", ctypes.c_ushort),
        ("SegSs", ctypes.c_ushort),
        ("EFlags", ctypes.c_uint32),
        ("Dr0", ctypes.c_uint64),
        ("Dr1", ctypes.c_uint64),
        ("Dr2", ctypes.c_uint64),
        ("Dr3", ctypes.c_uint64),
        ("Dr6", ctypes.c_uint64),
        ("Dr7", ctypes.c_uint64),
        ("Rax", ctypes.c_uint64),
        ("Rcx", ctypes.c_uint64),
        ("Rdx", ctypes.c_uint64),
        ("Rbx", ctypes.c_uint64),
        ("Rsp", ctypes.c_uint64),
        ("Rbp", ctypes.c_uint64),
        ("Rsi", ctypes.c_uint64),
        ("Rdi", ctypes.c_uint64),
        ("R8", ctypes.c_uint64),
        ("R9", ctypes.c_uint64),
        ("R10", ctypes.c_uint64),
        ("R11", ctypes.c_uint64),
        ("R12", ctypes.c_uint64),
        ("R13", ctypes.c_uint64),
        ("R14", ctypes.c_uint64),
        ("R15", ctypes.c_uint64),
        ("Rip", ctypes.c_uint64),
        # union { XMM_SAVE_AREA32 FltSave; struct { Header; Legacy; Xmm0..15 } }
        # is 512 bytes; the struct view only covers 416, so pad the rest.
        ("Header", M128A * 2),
        ("Legacy", M128A * 8),
        ("Xmm0", M128A),
        ("Xmm1", M128A),
        ("Xmm2", M128A),
        ("Xmm3", M128A),
        ("Xmm4", M128A),
        ("Xmm5", M128A),
        ("Xmm6", M128A),
        ("Xmm7", M128A),
        ("Xmm8", M128A),
        ("Xmm9", M128A),
        ("Xmm10", M128A),
        ("Xmm11", M128A),
        ("Xmm12", M128A),
        ("Xmm13", M128A),
        ("Xmm14", M128A),
        ("Xmm15", M128A),
        ("_FltSavePadding", ctypes.c_ubyte * 96),
        ("VectorRegister", M128A * 26),
        ("VectorControl", ctypes.c_uint64),
        ("DebugControl", ctypes.c_uint64),
        ("LastBranchToRip", ctypes.c_uint64),
        ("LastBranchFromRip", ctypes.c_uint64),
        ("LastExceptionToRip", ctypes.c_uint64),
        ("LastExceptionFromRip", ctypes.c_uint64),
    ]

    # CONTEXT field -> differently named _KTRAP_FRAME field
    _TRAP_FRAME_RENAMES = {"P5Home": "P5"}

    # Register groups a trap frame provides. Debug registers are left out: the
    # trap frame only holds meaningful Dr* values when debugging was active.
    TRAP_FRAME_CONTEXT_FLAGS = (
        CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT
    )

    def construct_cpu_context(self, trap_frame) -> None:
        """Fill this CONTEXT from a Volatility _KTRAP_FRAME object.

        Copies only fields that exist in both structures (plus P5 -> P5Home), so
        trap-frame-only members (ErrorCode, TrapFrame, Fill*, ...) are ignored.

        A trap frame does not save every register: R12-R15 and Xmm6-Xmm15 are
        not in it and stay 0, and Rbx/Rdi/Rsi/Rbp are only filled for some trap
        types.

        Raises:
            volatility3.framework.exceptions.InvalidAddressException (or a
            subclass such as SwappedInvalidAddressException) if the trap frame
            can't be read. Catch the base class and skip the thread.

        https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/ntos/amd64_x/ktrap_frame.htm
        https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context
        """
        trap_fields = set(trap_frame.vol.members)
        context_fields = {name for name, _ in self._fields_}

        mapping = {name: name for name in context_fields & trap_fields}
        mapping.update(
            {
                ctx_name: trap_name
                for ctx_name, trap_name in self._TRAP_FRAME_RENAMES.items()
                if trap_name in trap_fields
            }
        )

        for ctx_name, trap_name in mapping.items():
            value = getattr(trap_frame, trap_name)
            if ctx_name.startswith("Xmm"):
                xmm = getattr(self, ctx_name)
                xmm.Low = value.Low
                xmm.High = value.High
            else:
                setattr(self, ctx_name, value)

        self.ContextFlags = self.TRAP_FRAME_CONTEXT_FLAGS
