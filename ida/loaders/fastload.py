"""IDA loader: maps an x64 PE file and runs the fastload analyzer on it. The plugin then creates the functions."""
import os
import struct
import subprocess

import ida_auto
import ida_bytes
import ida_entry
import ida_ida
import ida_idaapi
import ida_idp
import ida_loader
import ida_nalt
import ida_name
import ida_segment
import ida_segregs
import ida_typeinf
import idc

FORMAT = 'Fastload x64 PE'  # the plugin looks for this name
# fastload.exe lives next to the "loaders" and "plugins" folders.
EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fastload.exe')

EXECUTE, READ, WRITE = 0x20000000, 0x40000000, 0x80000000  # section characteristics
IMPORT_TABLE, LOAD_CONFIG = 12, 10  # data directories


def read_header(li):
    """(image base, entry point, sections, data directories), or None if this is not an x64 PE file."""
    li.seek(0)
    d = li.read(4096) or b''  # None on error before IDA 9.0
    try:
        pe, = struct.unpack_from('<I', d, 60)
        if d[:2] != b'MZ' or d[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', d, pe + 4)[0] != 0x8664:
            return None
        count, = struct.unpack_from('<H', d, pe + 6)
        optional_size, = struct.unpack_from('<H', d, pe + 20)
        entry, = struct.unpack_from('<I', d, pe + 40)
        base, = struct.unpack_from('<Q', d, pe + 48)
        sections = []
        for i in range(count):
            s = pe + 24 + optional_size + 40 * i
            vsize, va, raw_size, raw = struct.unpack_from('<4I', d, s + 8)
            flags, = struct.unpack_from('<I', d, s + 36)
            name = d[s:s + 8].rstrip(b'\0').decode('latin1') or f'seg{i:03}'
            sections.append((name, va, vsize, raw_size, raw, flags))
        dir_count, = struct.unpack_from('<I', d, pe + 132)
        dirs = [struct.unpack_from('<II', d, pe + 136 + 8 * i) for i in range(min(dir_count, 16))]
    except struct.error:  # truncated
        return None
    return base, entry, sections, dirs + [(0, 0)] * (16 - len(dirs))


def accept_file(li, filename):
    # Before IDA 9.0, ida.exe has 32-bit addresses and leaves x64 files to ida64.exe.
    if ida_idaapi.BADADDR != 0xFFFFFFFFFFFFFFFF or not read_header(li):
        return 0
    return {'format': FORMAT, 'processor': 'metapc', 'options': 1 | ida_loader.ACCEPT_FIRST}


def add_segment(name, start, end, flags, selector, imports=False):
    s = ida_segment.segment_t()
    s.start_ea, s.end_ea = start, end
    s.bitness = 2  # 64-bit
    s.align, s.comb, s.sel = ida_segment.saRelPara, ida_segment.scPub, selector
    s.perm = (1 if flags & EXECUTE else 0) | (2 if flags & WRITE else 0) | (4 if flags & READ else 0)
    kind = 'XTRN' if imports else 'CODE' if flags & EXECUTE else 'DATA'
    ida_segment.add_segm_ex(s, name, kind, ida_segment.ADDSEG_NOSREG | ida_segment.ADDSEG_NOAA | ida_segment.ADDSEG_QUIET)


def add_segments(li, base, sections, dirs):
    code, data, default_ds = (ida_segment.allocate_selector(0) for _ in range(3))
    imports, imports_end = dirs[IMPORT_TABLE][0], sum(dirs[IMPORT_TABLE])
    for name, va, vsize, raw_size, raw, flags in sections:
        end = va + max(vsize, raw_size)
        parts = [(name, va, end, False)]
        if va <= imports < imports_end <= end:  # the import table is a segment of its own
            parts = [(name, va, imports, False), ('.idata', imports, imports_end, True), (name, imports_end, end, False)]
        for n, a, b, is_imports in parts:
            if a < b:
                add_segment(n, base + a, base + b, flags, code if flags & EXECUTE else data, is_imports)
        if raw_size:
            li.file2base(raw, base + va, base + va + raw_size, 1)
    ida_segregs.set_default_dataseg(default_ds)


def add_types(results):
    """The same environment as IDA's own PE loader: Visual C++ and the Windows API types."""
    ida_ida.inf_set_filetype(idc.FT_PE)
    ida_typeinf.set_compiler_id(idc.COMP_MS)
    ida_typeinf.add_til('mssdk64_win7', ida_typeinf.ADDTIL_DEFAULT)
    with open(os.path.join(results, 'imports.tsv'), encoding='utf-8') as f:
        if any(line.split('\t')[1].lower() == 'ntdll.dll' for line in f):
            ida_typeinf.add_til('ntapi64_win7', ida_typeinf.ADDTIL_DEFAULT)


def name_security_variables(config):
    """Stack cookie and Control Flow Guard pointers, from the load configuration directory at `config`."""
    for offset, name, declaration in (
        (88, '__security_cookie', 'uintptr_t __security_cookie;'),
        (112, '__guard_check_icall_fptr', None),
        (120, '__guard_dispatch_icall_fptr', None),
    ):
        if ida_bytes.get_dword(config) < offset + 8:
            continue
        ea = ida_bytes.get_qword(config + offset)
        if ida_segment.getseg(ea):
            ida_bytes.create_data(ea, ida_bytes.FF_QWORD, 8, ida_idaapi.BADADDR)
            ida_name.set_name(ea, name, ida_name.SN_NOWARN)
            if declaration:
                ida_typeinf.apply_cdecl(None, ea, declaration)


def load_file(li, neflags, fmt):
    base, entry, sections, dirs = read_header(li)
    path = ida_nalt.get_input_file_path()
    results = path + '.fastload'
    try:
        r = subprocess.run([EXE, path, results], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
    except OSError as e:
        print(f'[fastload] cannot run {EXE}: {e}')
        return 0
    print(r.stdout or r.stderr)
    if r.returncode:
        return 0

    ida_idp.set_processor_type('metapc', ida_idp.SETPROC_LOADER)
    ida_ida.inf_set_64bit(True)
    ida_nalt.set_imagebase(base)
    ida_auto.enable_auto(False)
    add_types(results)
    with open(os.path.join(results, 'layout.txt')) as f:
        if f.read() == 'memory':  # a raw memory dump: every section is at its address, not at its file offset
            sections = [(name, va, vsize, max(0, min(max(vsize, raw_size), li.size() - va)), va, flags)
                        for name, va, vsize, raw_size, _, flags in sections]
    add_segments(li, base, sections, dirs)
    if dirs[LOAD_CONFIG][0]:
        name_security_variables(base + dirs[LOAD_CONFIG][0])
    if entry:
        ida_entry.add_entry(base + entry, base + entry, 'start', False)
    return 1
