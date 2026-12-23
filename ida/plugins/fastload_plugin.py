"""IDA plugin: creates functions from the fastload results, first what you look at, the rest while IDA is idle.

Also adds whole-program search and carrying names over from another build (menu Search).
"""
import ctypes
import itertools
import mmap
import os
import struct
import subprocess
import time
from bisect import bisect_left, bisect_right

import ida_auto
import ida_bytes
import ida_diskio
import ida_frame
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_loader
import ida_nalt
import ida_name
import ida_netnode
import ida_segment
import ida_ua
import ida_xref
import idautils

FORMAT = 'Fastload x64 PE'  # the name the loader gives
# fastload.exe lives next to the "loaders" and "plugins" folders.
EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'fastload.exe')

MAX_CALLERS = 2000  # created at once; the rest of a very popular address follows in the background
SLICE = 4096  # bytes given to IDA's analysis at a time
READY = ord('R')  # netnode tag: functions that are complete, by address
NAMED = 1  # netnode index: names were given. Index 0 is how far analyse_all() is.
NAME_FLAGS = ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
SIGNATURES = ('vc64_14', 'vc64ucrt', 'vc64seh')


def read_column(path):
    """A file of 32-bit numbers, without loading it."""
    if not os.path.getsize(path):  # cannot be mapped
        return memoryview(b'').cast('I')
    with open(path, 'rb') as f:
        return memoryview(mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)).cast('I')


def find_import_module():
    """import_module() of IDA's own library, see loader.hpp in the IDA SDK. IDAPython can only read the list."""
    # Before IDA 9.0, the library with 64-bit addresses is ida64.dll. Later versions only have ida.dll.
    libraries = [os.path.join(ida_diskio.idadir(''), name) for name in ('ida64.dll', 'ida.dll')]
    try:
        f = ctypes.PyDLL(next(filter(os.path.exists, libraries))).import_module
    except (StopIteration, OSError, AttributeError) as e:
        print(f'[fastload] the Imports window stays empty: {e!r}')
        return lambda *args: None
    f.argtypes = ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_char_p
    f.restype = None
    return f


class Results:
    """The analyzer's output, and creating things in the database from it.

    Addresses named `rva` are relative to the image base.
    """

    def __init__(self, folder):
        self.base = ida_nalt.get_imagebase()
        self.dir = folder
        self.insn = ida_ua.insn_t()

        def col(name):
            return read_column(os.path.join(folder, name))

        # Ranges of functions. A range whose start is not its root is a separate part of the function at `root`.
        funcs = col('funcs.bin')
        self.start, self.end, self.root = (funcs[i::3].tolist() for i in range(3))
        self.tails = {}
        for i, (s, r) in enumerate(zip(self.start, self.root)):
            if s != r:
                self.tails.setdefault(r, []).append(i)
        self.to, self.frm = col('xref_to.bin'), col('xref_from.bin')  # sorted by `to`
        self.heads = col('heads.bin')  # one bit per address: an instruction starts here
        self.strs = col('strings.bin')

        # Kept in the database: how far work() is, and which functions are complete.
        self.node = ida_netnode.netnode('$ fastload progress', 0, True)
        self.here = None  # address just moved to, not visited yet
        self.done = set()  # visited functions and addresses
        self.native = []  # visited functions still waiting for IDA's own analysis
        self.soon = []  # callers left over from visits
        self.todo = self.work()
        self.pos = 0  # items of `todo` created
        self.analysed = 0  # ranges fully analysed

    def chunk(self, rva):
        """Index of the function range holding `rva`."""
        i = bisect_right(self.start, rva) - 1
        return i if i >= 0 and rva < self.end[i] else None

    def head(self, rva):
        return rva >> 5 < len(self.heads) and self.heads[rva >> 5] >> (rva & 31) & 1

    def make_insn(self, rva):
        ea = self.base + rva
        return ida_bytes.is_code(ida_bytes.get_flags(ea)) or ida_ua.create_insn(ea, self.insn) > 0

    def stub(self, i):
        """Register the function with its bounds; the body is created when it is first visited."""
        s, e = self.base + self.start[i], self.base + self.end[i]
        return bool(ida_funcs.get_func(s)) or (self.make_insn(self.start[i]) and ida_funcs.add_func(s, e))

    def pointer(self, ea, target):
        if ida_bytes.get_qword(ea) == target:
            ida_bytes.create_data(ea, ida_bytes.FF_QWORD | ida_bytes.FF_0OFF, 8, ida_idaapi.BADADDR)
        else:  # image-relative, as in exception and guard tables
            ida_bytes.create_data(ea, ida_bytes.FF_DWORD, 4, ida_idaapi.BADADDR)
        # IDA only adds this itself during auto-analysis.
        ida_xref.add_dref(ea, target, ida_xref.dr_O | ida_xref.XREF_USER)

    def pointers_to(self, rva):
        """Function pointers in data; references from code appear by themselves once that code exists."""
        for k in range(bisect_left(self.to, rva), bisect_right(self.to, rva)):
            if not self.head(self.frm[k]):
                self.pointer(self.base + self.frm[k], self.base + rva)

    def has_code_ref(self, rva):
        k = bisect_left(self.to, rva)
        return k < len(self.to) and self.to[k] == rva and bool(self.head(self.frm[k]))

    def refer(self, k):
        """Create the instruction or pointer that holds reference number `k`."""
        f = self.frm[k]
        if self.head(f):
            self.make_insn(f)
        else:
            self.pointer(self.base + f, self.base + self.to[k])

    def callers(self, rva):
        lo, end = bisect_left(self.to, rva), bisect_right(self.to, rva)
        hi = min(end, lo + MAX_CALLERS)
        for k in range(lo, hi):
            self.refer(k)
        if hi < end:
            self.soon.append(iter(range(hi, end)))

    def visit(self, ea):
        """Create the whole function at `ea`, its callees and the places that refer to it."""
        rva = ea - self.base
        if rva < 0:
            return
        i = self.chunk(rva)
        if i is None:
            if rva not in self.done:
                self.done.add(rva)
                self.callers(rva)
            return
        root = self.root[i]
        if root in self.done:
            return
        self.done.add(root)
        main = self.chunk(root)
        chunks = [main] + self.tails.get(root, [])
        if not self.node.altval(root, READY):
            for c in chunks:
                for _ in self.body(c):
                    pass
            self.stub(main)
            self.forget_frame(root)
            f = ida_funcs.get_func(self.base + root)
            for c in chunks[1:]:
                if f:
                    ida_funcs.append_func_tail(f, self.base + self.start[c], self.base + self.end[c])
            self.native.append(root)
        for c in chunks:
            for a in range(self.start[c], self.end[c]):
                if self.head(a) and ida_ua.decode_insn(self.insn, self.base + a):
                    self.stub_callee(self.insn.ops[0])
        self.callers(root)

    def forget_frame(self, rva):
        """The stack frame dates from before the function had code. IDA's analysis makes a new one if there is none.

        Deleting and adding the function would do it too, but closes its pseudocode window and loses the user's edits.
        """
        f = ida_funcs.get_func(self.base + rva)
        if f:
            ida_frame.del_frame(f)

    def stub_callee(self, op):
        if op.type in (ida_ua.o_near, ida_ua.o_far):
            t = self.chunk(op.addr - self.base)
            if t is not None and self.start[t] == self.root[t]:
                self.stub(t)

    def work(self):
        """Everything to create in the background, most useful first."""
        if not self.node.altval(0):  # otherwise it was all created before the database was saved
            yield from self.create()
        yield from self.analyse_all()

    def create(self):
        """Names, functions, strings and library functions."""
        if not self.node.altval(NAMED):  # only once: the user may have renamed some since
            yield from self.names()
            self.node.altset(NAMED, 1)
        for i, (s, r) in enumerate(zip(self.start, self.root)):
            if s == r:
                yield self.stub(i)
        for rva, n, wide in zip(*(self.strs[i::3].tolist() for i in range(3))):
            yield ida_bytes.create_strlit(self.base + rva, n, ida_nalt.STRTYPE_C_16 if wide else ida_nalt.STRTYPE_C)
        # Functions something refers to come first, so an unused copy does not take the plain name.
        starts = [s for s, r in zip(self.start, self.root) if s == r]
        used = [self.has_code_ref(s) for s in starts]
        for want in (True, False):
            for sig in SIGNATURES:  # one file at a time: switching makes IDA load it again
                for s, u in zip(starts, used):
                    if u == want:
                        yield ida_funcs.apply_idasgn_to(sig, self.base + s, False)
        yield from self.exception_table()

    def add_imports(self):
        """Name the imports and fill IDA's Imports window. Names the user gave are kept."""
        import_module = find_import_module()
        with open(os.path.join(self.dir, 'imports.tsv'), encoding='utf-8') as f:
            rows = [line.rstrip('\n').split('\t') for line in f]
        for module, slots in itertools.groupby(rows, lambda row: row[1]):
            node = ida_netnode.netnode()
            node.create()
            names = []
            for rva, _, *ordinal, name in slots:  # results of fastload 0.1.1 and older have no ordinal column
                ea = self.base + int(rva, 16)
                names.append((ea, name, ida_name.get_name(ea)))
                if any(ordinal):
                    node.altset(int(ordinal[0]), ea)
                else:
                    node.supset_ea(ea, name)
            # "win/64" is where IDA keeps the names of functions that are imported by number, such as those of MFC.
            import_module(os.path.splitext(module)[0].encode(), None, node.index(), None, b'win/64')
            for ea, name, before in names:
                if before not in ('', name):
                    ida_name.set_name(ea, before, NAME_FLAGS)
                elif not ida_name.get_name(ea):
                    ida_name.set_name(ea, name, NAME_FLAGS)

    def names(self):
        for name in ('exports.tsv', 'rtti.tsv'):
            with open(os.path.join(self.dir, name), encoding='utf-8') as f:
                for line in f:
                    rva, n = line.rstrip('\n').split('\t')
                    yield ida_name.set_name(self.base + int(rva, 16), n, NAME_FLAGS)

    def analyse(self, start, end):
        was = ida_auto.enable_auto(True)
        try:
            ida_auto.plan_and_wait(start, end)
        finally:
            ida_auto.enable_auto(was)

    def body(self, i):
        for a in range(self.start[i], self.end[i]):
            if self.head(a):
                self.make_insn(a)
                yield

    def complete(self, i):
        """IDA stretches a function over the int3 padding behind it: restore the end and mark the padding."""
        s, e = self.base + self.start[i], self.base + self.end[i]
        f = ida_funcs.get_func(s)
        if f and f.start_ea == s and f.end_ea > e and not ida_bytes.get_bytes(e, f.end_ea - e).strip(b'\xcc'):
            ida_funcs.set_func_end(s, e)
        n = -e % 16
        if n and ida_bytes.get_bytes(e, n) == b'\xcc' * n and not ida_bytes.is_code(ida_bytes.get_flags(e)):
            ida_bytes.create_align(e, n, 0)
        self.node.altset(self.start[i], 1, READY)

    def exception_table(self):
        """IDA records which exception-table entry describes a function as a reference to it."""
        seg = ida_segment.get_segm_by_name('.pdata')
        if not seg:
            return
        for ea in range(seg.start_ea, seg.end_ea - 11, 12):
            entry = ida_bytes.get_bytes(ea, 12)
            if not entry or entry[:4] == b'\0\0\0\0':
                return
            for k, rva in enumerate(struct.unpack('<3I', entry)):
                ida_bytes.create_data(ea + 4 * k, ida_bytes.FF_DWORD, 4, ida_idaapi.BADADDR)
                ida_xref.add_dref(ea + 4 * k, self.base + rva, ida_xref.dr_O | ida_xref.XREF_USER)
            yield

    def analyse_all(self):
        """Every body, then IDA's own analysis over it, in slices small enough to keep the window responsive.

        The progress is kept in the database, so this continues after save and reopen.
        """
        for i in range(self.node.altval(0), len(self.start)):
            yield from self.body(i)
            s, e = self.base + self.start[i], self.base + self.end[i]
            is_main = self.start[i] == self.root[i]
            if not self.node.altval(self.start[i], READY):
                if is_main:
                    self.stub(i)
                    self.forget_frame(self.start[i])
                for ea in range(s, e, SLICE):
                    self.analyse(ea, min(ea + SLICE, e))
                    yield
            if is_main:
                self.complete(i)
                self.pointers_to(self.start[i])
            self.analysed = i + 1
            self.node.altset(0, i + 1)

    def finish_visited(self):
        """IDA's own full analysis, for visited functions only: about 10 ms each, and it does not spread."""
        while self.native:
            root = self.native.pop()
            i = self.chunk(root)
            self.analyse(self.base + root, self.base + self.end[i])
            self.complete(i)

    def fill(self, seconds):
        """Do background work for `seconds`; False once everything is created."""
        stop = time.perf_counter() + seconds
        while self.soon:
            for k in self.soon[-1]:
                self.refer(k)
                if k & 15 == 0 and time.perf_counter() > stop:
                    return True
            self.soon.pop()
        for _ in self.todo:
            self.pos += 1
            if (self.analysed or self.pos & 15 == 0) and time.perf_counter() > stop:
                return True
        return False

    def tool(self, *args):
        """Run fastload.exe; its output as rows of columns."""
        r = subprocess.run([EXE, *args], capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if r.returncode:
            raise RuntimeError(r.stderr.strip())
        return [line.split('\t') for line in r.stdout.splitlines()]

    def find(self, kind, query):
        rows = self.tool('find', ida_nalt.get_input_file_path(), self.dir, kind, query)
        return [self.base + int(row[0], 16) for row in rows]

    def export_names(self):
        """Save function names given by a person or by symbols, for use in another build."""
        path = os.path.join(self.dir, 'names.tsv')
        n = 0
        with open(path, 'w', encoding='utf-8') as f:
            for ea in idautils.Functions():
                if ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                    f.write(f'{ea - self.base:x}\t{ida_name.get_name(ea)}\n')
                    n += 1
        return n, path

    def carry_names(self, old_pe):
        """Name functions here like their match in `old_pe`. Names already given here are kept."""
        old = old_pe + '.fastload'
        with open(os.path.join(old, 'names.tsv'), encoding='utf-8') as f:
            names = dict(line.rstrip('\n').split('\t', 1) for line in f)
        n = 0
        for a, b, _ in self.tool('match', old_pe, old, ida_nalt.get_input_file_path(), self.dir):
            rva = int(b, 16)
            ea = self.base + rva
            if a in names and self.stub(self.chunk(rva)) and not ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                n += bool(ida_name.set_name(ea, names[a], ida_name.SN_NOWARN | ida_name.SN_FORCE))
        return n, len(names)


def open_results():
    folder = ida_nalt.get_input_file_path() + '.fastload'
    if ida_loader.get_file_type_name() == FORMAT and os.path.isdir(folder):
        return Results(folder)


class decompiler_hooks_t(ida_hexrays.Hexrays_Hooks):
    """Knows when the decompiler is at work: IDA runs timers meanwhile, and changing functions then can crash it."""

    def __init__(self):
        super().__init__()
        self.last = 0

    def busy(self):
        # A failed decompilation has no last event, hence the time limit.
        return time.time() - self.last < 5

    def step(self, *args):
        self.last = time.time()
        return 0

    flowchart = microcode = preoptimized = locopt = glbopt = structural = step

    def maturity(self, cfunc, new_maturity):
        self.last = 0 if new_maturity == ida_hexrays.CMAT_FINAL else time.time()
        return 0


def refresh_pseudocode():
    """Decompile again what is on screen, now that the function is complete."""
    view = ida_hexrays.get_widget_vdui(ida_kernwin.get_current_widget())
    if view:
        view.refresh_view(True)


class visit_hooks_t(ida_kernwin.UI_Hooks):
    def __init__(self, results):
        super().__init__()
        self.results = results

    def screen_ea_changed(self, ea, prev_ea):
        # Only noted here: a pseudocode window can be in the middle of using the function that a visit recreates.
        self.results.here = ea


class database_hooks_t(ida_kernwin.UI_Hooks):
    def __init__(self, plugmod):
        super().__init__()
        self.plugmod = plugmod

    def ready_to_run(self):
        self.plugmod.begin()

    def database_inited(self, is_new_database, idc_script):
        self.plugmod.begin()

    def database_closed(self):
        self.plugmod.close()


class hits_t(ida_kernwin.Choose):
    def __init__(self, results, title, hits):
        super().__init__(title, [['Address', 18], ['Function', 30], ['Instruction', 60]])
        self.results, self.hits = results, hits

    def OnGetSize(self):
        return len(self.hits)

    def OnGetLine(self, n):
        ea, r = self.hits[n], self.results
        i = r.chunk(ea - r.base)
        func = ''
        if i is not None:
            f = r.base + r.root[i]
            func = ida_name.get_name(f) or f'sub_{f:X}'
        text = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_FORCE_CODE) or ''
        return [f'{ea:X}', func, ida_lines.tag_remove(text)]

    def OnSelectLine(self, n):
        ida_kernwin.jumpto(self.hits[n])
        return (ida_kernwin.Choose.NOTHING_CHANGED,)


class action_t(ida_kernwin.action_handler_t):
    def __init__(self, function):
        super().__init__()
        self.function = function

    def activate(self, ctx):
        try:
            self.function()
        except (RuntimeError, OSError) as e:
            ida_kernwin.warning(f'Fastload: {e}')
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class fastload_plugmod_t(ida_idaapi.plugmod_t):
    """One open database."""

    def __init__(self):
        super().__init__()
        self.started = time.time()
        self.finished = False
        self.results = self.hooks = self.decompiler = None
        self.actions = (
            ('fastload:bytes', 'find bytes...', lambda: self.search('bytes', 'Bytes, ?? matches anything')),
            ('fastload:value', 'find number in code...', lambda: self.search('value', 'Number, for example 0x1234')),
            ('fastload:text', 'find instruction text...', lambda: self.search('text', 'Part of an instruction (Intel syntax)')),
            ('fastload:export', 'export names for another build', self.export),
            ('fastload:carry', 'carry names over from another build...', self.carry),
        )
        self.database_hooks = database_hooks_t(self)
        self.database_hooks.hook()

    def begin(self):
        if self.results:
            return
        self.results = open_results()
        if not self.results:
            return
        if not ida_nalt.get_import_module_qty():
            self.results.add_imports()
        self.hooks = visit_hooks_t(self.results)
        self.hooks.hook()
        if ida_hexrays.init_hexrays_plugin():
            self.decompiler = decompiler_hooks_t()
            self.decompiler.hook()
        ida_kernwin.register_timer(50, self.tick)
        for name, label, function in self.actions:
            ida_kernwin.register_action(ida_kernwin.action_desc_t(name, 'Fastload: ' + label, action_t(function)))
            ida_kernwin.attach_action_to_menu('Search/', name, ida_kernwin.SETMENU_APP)
        print(f'[fastload] ready, creating {len(self.results.start)} functions, names and strings in the background')

    def search(self, kind, prompt):
        query = ida_kernwin.ask_str('', 0, prompt)
        if query:
            hits = self.results.find(kind, query)
            hits_t(self.results, f'{len(hits)} hits: {query}', hits).Show()

    def export(self):
        print('[fastload] exported {} names to {}'.format(*self.results.export_names()))

    def carry(self):
        old = ida_kernwin.ask_file(False, '*.*', "The other build's executable (names already exported there)")
        if old:
            print('[fastload] carried over {} of {} names'.format(*self.results.carry_names(old)))

    def tick(self):
        if not self.results:
            return -1  # closed: stops the timer. unregister_timer() can deadlock when a script closes the database.
        if self.decompiler and self.decompiler.busy():
            return 50
        if not self.finished:
            # IDA's window turns it on at some point after start; it would compete for this thread.
            # Yours to switch on once finished.
            ida_auto.enable_auto(False)
        r = self.results
        if r.here is not None:
            ea, r.here = r.here, None
            r.visit(ea)
        if r.native:
            r.finish_visited()
            if self.decompiler:
                refresh_pseudocode()
        if r.fill(0.04):
            return 10
        if not self.finished:
            self.finished = True
            seconds = time.time() - self.started
            print(f'[fastload] finished: {ida_funcs.get_func_qty()} functions, {seconds:.0f}s after start')
        return 200

    def run(self, arg):
        return False

    def close(self):
        """Release everything explicitly: the hooks refer back to this object, so it is never collected on its own."""
        if self.results:
            self.hooks.unhook()
            if self.decompiler:
                self.decompiler.unhook()
            for name, _, _ in self.actions:  # they belong to this database
                ida_kernwin.unregister_action(name)
        self.database_hooks.unhook()  # each database gets its own instance
        self.results = self.hooks = self.decompiler = None


class fastload_plugin_t(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    comment = 'Creates functions from fastload results'
    help = ''
    wanted_name = 'Fastload'
    wanted_hotkey = ''

    def init(self):
        return fastload_plugmod_t()

    # Before IDA 8.3 the base class has no default for these.
    def run(self, arg):
        pass

    def term(self):
        pass


def PLUGIN_ENTRY():
    return fastload_plugin_t()
