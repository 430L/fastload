"""Checks IDA's list of imports after loading a small made-up file with fastload. Needs IDA 9 or newer.

    cargo build --release
    copy target\\release\\fastload.exe ida
    python tests/ida_imports.py "C:\\Program Files\\IDA Professional 9.3"
"""
import os
import shutil
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE, CODE, DATA = 0x140000000, 0x1000, 0x2000  # addresses in the made-up file

IMPORTS = [
    ('KERNEL32.dll', ['GetTickCount', 'Sleep']),
    ('WS2_32.dll', ['WSASocketW', 3]),
    ('sample.part.dll', ['alpha', 7]),
    ('WINSPOOL.DRV', ['OpenPrinterW']),
]
DELAYED = [('KERNEL32.dll', ['Beep']), ('late.dll', [9])]
# What IDA's own PE loader lists for this file: module, then name and ordinal.
EXPECTED = [
    ('KERNEL32', [('GetTickCount', 0), ('Sleep', 0)]),
    ('WS2_32', [('WSASocketW', 0), ('closesocket', 3)]),
    ('sample.part', [('alpha', 0), ('sample.part_7', 7)]),
    ('WINSPOOL', [('OpenPrinterW', 0)]),
    ('KERNEL32', [('Beep', 0)]),
    ('late', [('late_9', 9)]),
]


def make_exe(path):
    """An x64 exe with one function, which calls every import."""
    delayed_at = 20 * (len(IMPORTS) + 1)
    data = bytearray(delayed_at + 32 * (len(DELAYED) + 1))
    slots = []

    def put(b):
        data.extend(bytes(-len(data) % 8))
        data.extend(b)
        return DATA + len(data) - len(b)

    def tables(module, entries):
        name = put(module.encode() + b'\0')
        thunks = [1 << 63 | e if isinstance(e, int) else put(b'\0\0' + e.encode() + b'\0') for e in entries]
        names, addresses = (put(struct.pack(f'<{len(thunks) + 1}Q', *thunks, 0)) for _ in range(2))
        slots.extend(addresses + 8 * i for i in range(len(entries)))
        return name, names, addresses

    for i, entry in enumerate(IMPORTS):
        name, names, addresses = tables(*entry)
        struct.pack_into('<5I', data, 20 * i, names, 0, 0, name, addresses)
    for i, entry in enumerate(DELAYED):
        name, names, addresses = tables(*entry)
        struct.pack_into('<8I', data, delayed_at + 32 * i, 1, name, 0, addresses, names, 0, 0, 0)

    code = b'\x48\x83\xec\x28'  # sub rsp, 28h
    for slot in slots:
        code += b'\xff\x15' + struct.pack('<i', slot - CODE - len(code) - 6)  # call [slot]
    code += b'\x48\x83\xc4\x28\xc3'  # add rsp, 28h; ret

    dirs = [(0, 0)] * 16
    dirs[1], dirs[13] = (DATA, delayed_at), (DATA + delayed_at, 32 * (len(DELAYED) + 1))
    header = b'MZ'.ljust(60, b'\0') + struct.pack('<I', 64) + b'PE\0\0'
    header += struct.pack('<HHIIIHH', 0x8664, 2, 0, 0, 0, 240, 0x22)
    header += struct.pack('<HBBIIIIIQII', 0x20b, 14, 0, 0x200, 0x1000, 0, CODE, CODE, BASE, 0x1000, 0x200)
    header += struct.pack('<6HIIIIHH4QII', 6, 0, 0, 0, 6, 0, 0, 0x3000, 0x200, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    header += b''.join(struct.pack('<II', *d) for d in dirs)
    for name, start, size, offset, flags in (
        (b'.text', CODE, 0x200, 0x200, 0x60000020),
        (b'.rdata', DATA, 0x1000, 0x400, 0x40000040),
    ):
        header += struct.pack('<8s6I2HI', name, size, start, size, offset, 0, 0, 0, 0, flags)
    with open(path, 'wb') as f:
        f.write(header.ljust(0x200, b'\0') + code.ljust(0x200, b'\0') + data.ljust(0x1000, b'\0'))


def imports():
    """The same shape as EXPECTED, and the address of every import."""
    import ida_nalt

    modules, addresses = [], []
    for i in range(ida_nalt.get_import_module_qty()):
        entries = []

        def add(ea, name, ordinal):
            entries.append((name, ordinal))
            addresses.append(ea)
            return True

        ida_nalt.enum_import_names(i, add)
        modules.append((ida_nalt.get_import_module_name(i), entries))
    return modules, addresses


def main(ida):
    os.environ['IDADIR'], os.environ['IDAUSR'] = ida, os.path.join(ROOT, 'ida')
    sys.path[:0] = [os.path.join(ida, 'idalib', 'python'), os.path.join(ROOT, 'ida', 'plugins')]
    sys.dont_write_bytecode = True
    import idapro

    folder = os.path.join(ROOT, 'target', 'ida_imports')
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    path = os.path.join(folder, 'imports.exe')
    make_exe(path)
    assert idapro.open_database(path, False) == 0
    import fastload_plugin
    import ida_loader
    import ida_nalt
    import ida_name
    import idautils

    def finish():  # without a window, the timer that does the background work never fires
        for _ in fastload_plugin.open_results().work():
            pass

    assert ida_loader.get_file_type_name() == fastload_plugin.FORMAT
    finish()
    modules, addresses = imports()
    assert modules == EXPECTED, modules
    for ea in addresses:
        assert any(BASE + CODE <= x.frm < BASE + DATA for x in idautils.XrefsTo(ea)), hex(ea)
    names = [name for _, entries in EXPECTED for name, _ in entries]
    assert [ida_name.get_name(ea) for ea in addresses] == names

    # Names the user gave stay, also when an older fastload left the list empty.
    by_name, by_ordinal = (addresses[names.index(name)] for name in ('Sleep', 'closesocket'))
    for forget in False, True:
        ida_name.set_name(by_name, 'my_name')
        ida_name.set_name(by_ordinal, 'my_ordinal')
        if forget:
            while ida_nalt.get_import_module_qty():  # one call does not delete all of them
                ida_nalt.delete_imports()
        idapro.close_database(True)
        assert idapro.open_database(path + '.i64', False) == 0
        finish()
        assert [(m, len(e)) for m, e in imports()[0]] == [(m, len(e)) for m, e in EXPECTED]
        assert ida_name.get_name(by_name) == 'my_name'
        assert ida_name.get_name(by_ordinal) == 'my_ordinal'
    idapro.close_database(False)
    print('ok')


if __name__ == '__main__':
    main(sys.argv[1])
