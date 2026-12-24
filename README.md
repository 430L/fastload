# fastload

Opens large x64 Windows programs in IDA much faster: you can start working right away instead of waiting for the
initial analysis to finish.

A small Rust program finds the functions, instructions, references, strings, jump tables and C++ class names of an
exe or dll, using all CPU cores. An IDA loader and plugin put the results into the database. The function you look at
is completed first, the rest follows while IDA is idle.

It is not a replacement for IDA or a port of it. You need your own copy of IDA.

## Numbers

Measured on a Ryzen 7 4800H with IDA 9.3, on two DLLs that come with Windows 10.

| | winhttp.dll (1.1 MB) | d3dcompiler_47.dll (4.5 MB) |
| --- | --- | --- |
| fastload.exe on its own | 0.03 s | 0.05 s |
| IDA with fastload: ready to browse | 0.6 s | 0.8 s |
| IDA with fastload: background work finished | 16 s | 50 s |
| IDA alone: analysis finished | 18 s | 51 s |

So these files are ready to work with about 30 and 60 times sooner.

Compared with IDA's finished analysis, fastload found 2819 of 2820 functions in the first file and 7146 of 7357 in the
second. Nearly all of the missing ones are stubs of 14 to 17 bytes that are only reached by a jump. It also lists 212
and 56 functions that IDA does not; these were not checked one by one.

The one part that does not get faster is IDA's own complete analysis of every function. It runs in the background while
you work, and can take many hours for a very large program. Until it gets there, functions you have not visited yet have
their address, size and name, but no finished stack frame.

## Which IDA versions

| IDA | |
| --- | --- |
| 9.3 | Tested. |
| 7.5 to 9.2 | Should work, not tested. The IDA functions it uses were looked up in the published IDAPython sources for 7.5, 7.7, 8.4 and 9.1. |
| 7.4 and older | Does not work: the plugin interface it uses was added in 7.5. |
| IDA Free | Does not work: it has no IDAPython. |

- Windows only, with IDAPython on Python 3.8 or newer.
- x64 exe, dll and sys files only. Everything else opens in IDA as usual.
- Before IDA 9.0, use `ida64.exe`. In `ida.exe` fastload stays out of the way.
- Pseudocode (F5) needs a Hex-Rays decompiler license, as always.

## Install

Get the zip from the releases page, or build it yourself (see below). Copy `fastload.exe` and the folders `loaders` and
`plugins` into your IDA user folder, which is normally:

```
%APPDATA%\Hex-Rays\IDA Pro
```

If you have set the `IDAUSR` environment variable, use that folder instead.

Then open a file as usual. "Fastload x64 PE" is now first in the list of formats. Pick IDA's own "Portable
executable" to open a file without fastload. To uninstall, delete `fastload.exe`, `loaders\fastload.py` and
`plugins\fastload_plugin.py`.

To try it without installing, set `IDADIR` to your IDA folder and drop a file on `fastload-ida.cmd`:

```
setx IDADIR "C:\Program Files\IDA Professional 9.3"
```

The results are written to a folder next to the file, `name.exe.fastload`, so the file has to be somewhere you can
write to. Keep that folder as long as you use the database.

## In IDA

The Search menu has five more entries:

- **find bytes**: `48 8B ?? 05`, where `??` matches anything
- **find number in code**: a constant or offset, such as `0x1234`
- **find instruction text**: part of an instruction, such as `cpuid`
- **export names for another build**, **carry names over from another build**: open the old version and export its names,
  then open the new version and choose the old file. Functions are paired when their code is the same apart from
  addresses, or when paired functions call them at the same place. Names you already gave are kept.

## Without IDA

```
fastload <pe> <outdir>
fastload find <pe> <outdir> bytes|value|text <query>
fastload match <old pe> <old outdir> <new pe> <new outdir>
```

The `.bin` files are little-endian 32-bit numbers. All addresses are relative to the image base.

| File | Content |
| --- | --- |
| `layout.txt` | `file`, or `memory` for a raw memory dump |
| `funcs.bin` | start, end, root. A range with a different root is a separate part of the function at that root. |
| `heads.bin` | one bit per address, set where an instruction starts |
| `xref_to.bin`, `xref_from.bin` | references, sorted by target |
| `tables.bin` | jump tables: jump, table, count, then the targets |
| `unresolved.bin` | indirect jumps that were not understood |
| `strings.bin` | address, length in bytes with terminator, 1 if UTF-16 |
| `imports.tsv` | address in hex, module, ordinal if imported by number, name |
| `exports.tsv`, `rtti.tsv` | address in hex, name |

## Build

Needs Rust 1.88 or newer.

```
cargo test
cargo build --release
copy target\release\fastload.exe ida
```

The `ida` folder then has everything the install step needs. The tests use DLLs from your own Windows folder.
The IDA part has a test of its own, which needs IDA 9 or newer with a license: `python tests/ida_imports.py <IDA folder>`.

## Limits

- Packed or encrypted code cannot be read from the file, because it is only unpacked when the program runs. For UPX, run
  `upx -d` on the file first. For other packers, open a memory dump of the running program.
- Memory dumps can be raw copies of the loaded program or rebuilt PE files. They need intact PE headers, and raw copies
  also need their exception table.
- Damaged files give an error or partial results. A file built on purpose to waste time or memory still can.

## License

MIT
