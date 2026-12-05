def create_minidump_string(s: str, byteorder="little") -> bytes:
    """Generates MINIDUMP_STRING struct
        typedef struct _MINIDUMP_STRING {
            ULONG32 Length;
            WCHAR   Buffer[0];
        } MINIDUMP_STRING, *PMINIDUMP_STRING;
    Args:
        s (str): String

    Returns:
        bytes: raw bytes of the MINIDUMP_STRING struct
    """
    s_enc = s.encode("UTF-16LE")
    return len(s_enc).to_bytes(4, signed=False, byteorder=byteorder) + s_enc + b"\x00\x00"
