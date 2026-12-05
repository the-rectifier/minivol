# minivol

Turn processes in a Windows memory image into user-mode Minidumps (`.dmp`).

`minivol` uses [Volatility 3](https://github.com/volatilityfoundation/volatility3)
as a library. It finds the kernel once, then builds a Minidump for each
requested process from its threads, modules, handles and memory. The result can
be opened in tools that read Minidumps, such as WinDbg.

## Why

This is basically a port of the MemProcFS functionality with the volatility primitives.
This was my University [Thesis](https://dias.library.tuc.gr/entities/publication/547824b0-bf4a-41fc-92ec-a9d784300bf1) and an opportunity for me to learn (a ton) more about

- Memory Forensics
- Volatility
- Windows Internals

And was also a tool that was absent from my toolbox

## Requirements

- Python 3.10 or newer
- A memory image of a **64-bit** Windows machine, in any format Volatility 3 can
  read (raw, crash dump, and so on)
- The packages in `requirements.txt`

```bash
uv venv --python 3.12
uv pip install -r requirements.txt
```

## Usage

```bash
uv run minivol.py -f <memory image> -p <pid> [<pid> ...] [-o <dir>] [-v]
```

| Option | Meaning |
|---|---|
| `-f`, `--file` | Memory image to read |
| `-p`, `--pid` | One or more process IDs to dump |
| `-o`, `--output-dir` | Where to write the dumps, created if missing (default: current directory) |
| `-v`, `--verbose` | `-v`: explain what was skipped and why, plus Volatility's progress steps. `-vv`: also Volatility's debug output |

Each process is written to `pid.<pid>.dmp` in the output directory. Progress
and per-process results go to stderr, a summary table to stdout:

```console
$ uv run minivol.py -f win10.dmp -p 796 1008 5984 99999 -o dumps
✓ 796 svchost.exe → dumps/pid.796.dmp (21.9 MiB)
✓ 1008 svchost.exe → dumps/pid.1008.dmp (44.3 MiB)
✓ 5984 backgroundTask → dumps/pid.5984.dmp (24.3 MiB)
! 99999: no such process in the image
Minidumps
┏━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━┓
┃   PID ┃ Process        ┃ Threads ┃ Modules ┃ Handles ┃ Regions ┃   In RAM ┃     File ┃ Time ┃ Result       ┃
┡━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━┩
│   796 │ svchost.exe    │      21 │      99 │    1501 │    2633 │ 21.6 MiB │ 21.9 MiB │ 1.6s │ pid.796.dmp  │
│  1008 │ svchost.exe    │      41 │     230 │    2081 │    7058 │ 43.6 MiB │ 44.3 MiB │ 3.5s │ pid.1008.dmp │
│  5984 │ backgroundTask │       8 │      70 │     324 │    3197 │ 24.0 MiB │ 24.3 MiB │ 1.0s │ pid.5984.dmp │
│ 99999 │                │         │         │         │         │          │          │      │ not found    │
└───────┴────────────────┴─────────┴─────────┴─────────┴─────────┴──────────┴──────────┴──────┴──────────────┘
```

If one process can't be dumped, `minivol` reports it, deletes its partial file
and moves on to the next process.

## What goes into a dump

| Stream | Contents |
|---|---|
| ThreadList | Each thread's registers, taken from its kernel trap frame, and the used part of its user stack |
| ThreadInfoList | Thread times, start address, affinity, exit status |
| ModuleList | Loaded DLLs and the EXE, with CodeView (PDB) records so debuggers can find symbols |
| UnloadedModuleList | Recently unloaded DLLs, from `ntdll!RtlpUnloadEventTrace` |
| MiscInfo | PID, process times, CPU speed |
| SystemInfo | Windows version and build, CPU vendor, model and count |
| HandleData | Open handles, with object type and name |
| MemoryInfoList | Every allocated region (VAD) of the process: address, size, type, protection |
| Memory64List | The bytes of every page that was in RAM when the image was taken |

## How it works

`minivol.py` has three main parts:

- **`Session`** runs Volatility's automagic once, limited to Windows, to find
  the memory layers and the kernel. Everything after that reuses the same
  context, so the image is scanned only once. `Session.pop_shell()` opens a
  volshell on that context, which helps when debugging.
- **`ImageState`** holds values that are the same for every process in the
  image: kernel tables, the clock tick length, CPU and OS information, the
  handle type map. It is built once and shared by all processes.
- **`MinidumpBuilder`** builds the dump for one process. Its `gather_*` methods
  read the data and its `_write_*` methods lay out the streams. All file offsets
  come from one place (`_add`), and process memory is copied from the image
  straight into the output file, never held in RAM all at once.

The Minidump structures, defined with `ctypes`, are in the `structs/` package.

## Limitations

- **Only memory that was in RAM ends up in the dump.** Pages that were paged out
  are listed in MemoryInfoList but have no data, and paged-out parts of a
  thread's stack are filled with zeros.
- **Paged-out heap pages may be marked as reserved.** A gap in memory counts as
  committed only when the whole allocation is known to be committed.
- **Only 64-bit processes are handled.** 32-bit (WoW64) modules and memory
  layouts are not.
- **Handle attributes are always 0.** Volatility's handle walker doesn't keep
  the handle table entry they're stored in.
- **Some threads are left out of ThreadList.** Threads whose trap frame can't be
  read have no register state, so they're skipped. They still appear in
  ThreadInfoList.
- **Uses only VAD reconstruction** so only "proper" PTEs will get written.
  MemProcFS for example also scans prototype PTEs and in a way, it can get more complete
  Image mapped regions!

## LLM/AI Usage Disclosure

This code is the (proper) rewrite of my PoC code that was used for my thesis.
The PoC code was entirely written by a human (me (?)) and LLMs had been used purely for research into Windows Internals.
The PoC code was written almost 1.5 years ago, I just now got the time to properly rewrite it...
This code however has parts written by a clanker, mainly the output part (`MinidumpBuilder.build()` and surrounding methods)
and a rewritten part of the memory re-organization for optimization reasons.

As such, I will _not_ be submitting this to the Volatility plugin competition.

## License

`minivol` is licensed under the GNU General Public License v3.0. See
[LICENSE](LICENSE).
