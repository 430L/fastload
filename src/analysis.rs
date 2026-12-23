//! Follows the code itself: instructions, functions, references and jump tables.
use crate::pe::{Image, rd16, rd32};
use crate::tables::{Range, eh_functions, exports, guard_table, pdata, relocs, scan_pointers};
use iced_x86::{Code, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

/// One bit per address, set from many threads.
pub struct Bits(pub Vec<AtomicU64>);
impl Bits {
    fn new(n: u32) -> Self {
        Bits((0..n / 64 + 1).map(|_| AtomicU64::new(0)).collect())
    }
    /// True if this call set the bit.
    fn set(&self, i: u32) -> bool {
        let m = 1 << (i % 64);
        self.0[(i / 64) as usize].fetch_or(m, Relaxed) & m == 0
    }
    pub fn get(&self, i: u32) -> bool {
        self.0[(i / 64) as usize].load(Relaxed) >> (i % 64) & 1 != 0
    }
    pub fn count(&self) -> u64 {
        self.0.par_iter().map(|w| w.load(Relaxed).count_ones() as u64).sum()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    Call,
    Jump,
    Read,
    Write,
    Offset,
    Table,
    Pointer,
}
pub type Xref = (u32, u32, Kind);

#[derive(Default)]
struct Out {
    xrefs: Vec<Xref>,
    calls: Vec<u32>,
    ijmps: Vec<u32>,
    bad: Vec<u32>,
}
impl Out {
    fn join(mut self, mut o: Out) -> Out {
        if self.xrefs.len() < o.xrefs.len() {
            std::mem::swap(&mut self, &mut o);
        }
        self.xrefs.append(&mut o.xrefs);
        self.calls.append(&mut o.calls);
        self.ijmps.append(&mut o.ijmps);
        self.bad.append(&mut o.bad);
        self
    }
}

/// True if execution never continues behind `i`.
fn ends_flow(i: &Instruction) -> bool {
    use FlowControl::*;
    matches!(i.flow_control(), Return | UnconditionalBranch | IndirectBranch | Exception)
}

struct Ctx<'a> {
    img: &'a Image<'a>,
    ranges: &'a [Range],
    heads: &'a Bits,
    starts: &'a Bits,
}

impl Ctx<'_> {
    fn range(&self, rva: u32) -> Option<&Range> {
        let r = &self.ranges[self.ranges.partition_point(|r| r.start <= rva).checked_sub(1)?];
        (rva < r.end).then_some(r)
    }

    /// Follow all flow from `seed`. Which instructions end up claimed is a reachability closure,
    /// so the merged result does not depend on thread scheduling.
    fn trace(&self, seed: u32, out: &mut Out) {
        let (img, mut stack, mut ins) = (self.img, vec![seed], Instruction::default());
        while let Some(from) = stack.pop() {
            if !img.exec(from) || self.heads.get(from) {
                continue;
            }
            let mut dec = img.decoder(from);
            while dec.can_decode() {
                let ip = (dec.ip() - img.base) as u32;
                // Ran into the next function: the preceding call did not return.
                if ip != from && self.starts.get(ip) {
                    break;
                }
                dec.decode_out(&mut ins);
                if ins.is_invalid() {
                    out.bad.push(ip);
                    break;
                }
                if !self.heads.set(ip) {
                    break;
                }
                if ins.is_ip_rel_memory_operand()
                    && let Some(t) = img.rva(ins.ip_rel_memory_address())
                {
                    let kind = match (ins.mnemonic(), ins.op0_kind()) {
                        (Mnemonic::Lea, _) => Kind::Offset,
                        (
                            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Call | Mnemonic::Jmp,
                            _,
                        ) => Kind::Read,
                        (_, OpKind::Memory) => Kind::Write,
                        _ => Kind::Read,
                    };
                    out.xrefs.push((ip, t, kind));
                }
                let near = matches!(ins.op0_kind(), OpKind::NearBranch64)
                    .then(|| img.rva(ins.near_branch_target()))
                    .flatten();
                match ins.flow_control() {
                    FlowControl::Call => {
                        if let Some(t) = near {
                            out.xrefs.push((ip, t, Kind::Call));
                            if img.exec(t) {
                                out.calls.push(t);
                            }
                        }
                    }
                    FlowControl::ConditionalBranch | FlowControl::XbeginXabortXend => {
                        if let Some(t) = near {
                            out.xrefs.push((ip, t, Kind::Jump));
                            stack.push(t);
                        }
                    }
                    FlowControl::UnconditionalBranch => {
                        if let Some(t) = near {
                            out.xrefs.push((ip, t, Kind::Jump));
                            stack.push(t);
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if ins.op0_kind() == OpKind::Register {
                            out.ijmps.push(ip);
                        }
                        break;
                    }
                    FlowControl::Return | FlowControl::Exception => break,
                    FlowControl::Interrupt => {
                        if matches!(ins.code(), Code::Int3)
                            || ins.mnemonic() == Mnemonic::Int && ins.immediate8() == 0x29
                        {
                            break;
                        }
                    }
                    FlowControl::Next | FlowControl::IndirectCall => {}
                }
            }
        }
    }

    fn plausible(&self, rva: u32) -> bool {
        self.flow_end(rva).is_some()
    }

    /// Where straight-line decoding from `rva` reaches the end of a flow; None if it hits garbage first.
    fn flow_end(&self, rva: u32) -> Option<u32> {
        for i in self.img.decoder(rva).into_iter().take(4096) {
            // 00 00 decodes as an instruction, but is data.
            if i.is_invalid()
                || i.code() == Code::Add_rm8_r8
                    && i.len() == 2
                    && i.op0_kind() == OpKind::Memory
                    && i.memory_base() == Register::RAX
            {
                return None;
            }
            if ends_flow(&i) || i.code() == Code::Int3 {
                return Some((i.next_ip() - self.img.base) as u32);
            }
        }
        None
    }

    /// Recognise `jmp reg` through a table of offsets: target = base + table[index].
    /// Returns the table, its targets, and the entry width if the table size is a guess, else 0.
    fn jump_table(&self, jmp: u32) -> Option<(u32, Vec<u32>, usize)> {
        let img = self.img;
        let decode = |rva: u32| img.decoder(rva).decode();
        let lo = self.range(jmp).map_or(0, |r| r.start).max(jmp.saturating_sub(512));
        // Walk back only over instructions that end exactly where the next one starts, and not past the end of another flow.
        let (mut prev, mut at) = (Vec::<Instruction>::new(), jmp);
        while prev.len() < 64 {
            let before = (lo.max(at.saturating_sub(15))..at)
                .rev()
                .filter(|&a| self.heads.get(a))
                .map(decode)
                .find(|i| i.next_ip() == img.base + at as u64)
                .filter(|i| !ends_flow(i));
            // Nothing falls through to here: continue from the branch that jumps here, which usually holds the bound check.
            let Some(i) = before.or_else(|| {
                let r = self.range(jmp)?;
                (r.start.max(at.saturating_sub(0x8000))..r.end.min(at.saturating_add(0x8000)))
                    .filter(|&a| {
                        self.heads.get(a)
                            && matches!(img.at(a).first(), Some(0x70..=0x7f | 0x0f | 0xe9 | 0xeb))
                    })
                    .map(decode)
                    .find(|i| {
                        i.op0_kind() == OpKind::NearBranch64 && i.near_branch_target() == img.base + at as u64
                    })
            }) else {
                break;
            };
            at = (i.ip() - img.base) as u32;
            if prev.iter().any(|p| p.ip() == i.ip()) {
                break;
            }
            prev.push(i);
        }
        let target = decode(jmp).op0_register();
        let sets = |i: &Instruction, r: Register| {
            i.op_count() > 0
                && i.op0_kind() == OpKind::Register
                && i.op0_register().full_register() == r
                && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push)
        };
        let add = prev.iter().position(|i| sets(i, target))?;
        let a = &prev[add];
        if a.mnemonic() != Mnemonic::Add || a.op1_kind() != OpKind::Register {
            return None;
        }
        let load_of = |r: Register| {
            prev[add + 1..].iter().position(|i| sets(i, r)).map(|p| p + add + 1).filter(|&p| {
                prev[p].op1_kind() == OpKind::Memory
                    && match prev[p].mnemonic() {
                        Mnemonic::Mov | Mnemonic::Movsxd => prev[p].memory_index_scale() == 4,
                        Mnemonic::Movzx => {
                            prev[p].memory_index_scale() == 2 && prev[p].memory_size().size() == 2
                        }
                        _ => false,
                    }
            })
        };
        let (load, base_reg) = match load_of(a.op0_register()) {
            Some(l) => (l, a.op1_register()),
            None => (load_of(a.op1_register())?, a.op0_register()),
        };
        let lea_of = |r: Register, after: usize| {
            prev[after..]
                .iter()
                .find(|i| sets(i, r))
                .filter(|i| i.mnemonic() == Mnemonic::Lea && i.is_ip_rel_memory_operand())
                .and_then(|i| img.rva(i.ip_rel_memory_address()))
        };
        let l = &prev[load];
        let width = l.memory_index_scale() as usize;
        // MSVC keeps the image base in a register for the whole function; every target is validated below.
        let far_image_base = || {
            (l.memory_base() == base_reg
                && l.memory_displacement64() >= 0x1000
                && !prev.iter().any(|i| sets(i, base_reg)))
            .then_some(0)
        };
        let base = lea_of(base_reg, add + 1).or_else(far_image_base)?;
        let table_base = if l.memory_base() == base_reg { base } else { lea_of(l.memory_base(), load + 1)? };
        let table = table_base.wrapping_add(l.memory_displacement64() as u32);
        // Nearest bound check: cmp x, N followed by ja/jae.
        let bound = prev.windows(2).skip(load).find_map(|w| {
            let n = match w[0].mnemonic() {
                Mnemonic::Ja | Mnemonic::Jbe => 1,
                Mnemonic::Jae | Mnemonic::Jb => 0,
                _ => return None,
            };
            (w[1].mnemonic() == Mnemonic::Cmp
                && w[1].op1_kind() != OpKind::Register
                && w[1].op1_kind() != OpKind::Memory)
                .then(|| w[1].immediate(1).wrapping_add(n))
        });
        // A byte lookup in front of the table: the table size is the largest looked-up value + 1.
        let index = l.memory_index().full_register();
        let bytes = prev[load + 1..].iter().find(|i| sets(i, index)).filter(|i| {
            i.mnemonic() == Mnemonic::Movzx
                && i.op1_kind() == OpKind::Memory
                && i.memory_size().size() == 1
                && i.memory_index_scale() == 1
                && i.memory_base() == base_reg
                && i.memory_index() != Register::None
        });
        let n = match (bytes, bound) {
            (Some(b), Some(n)) => img
                .at(base.wrapping_add(b.memory_displacement64() as u32))
                .get(..n as usize)?
                .iter()
                .max()
                .map(|&m| m as u64 + 1)?,
            (Some(_), None) => return None,
            (None, n) => n.unwrap_or(4096),
        };
        if n > 65536 {
            return None;
        }
        let root = self.range(jmp).map(|r| r.root);
        let d = img.at(table);
        let ok = |t: u32| img.exec(t) && self.range(t).map(|r| r.root) == root;
        let entry = |i: usize| if width == 2 { rd16(d, 2 * i).map(u32::from) } else { rd32(d, 4 * i) };
        let targets: Vec<u32> = (0..n as usize)
            .map_while(|i| entry(i).map(|o| base.wrapping_add(o)).filter(|&t| ok(t)))
            .collect();
        // With a known bound every entry must be valid; otherwise the pattern was misread.
        (!targets.is_empty() && (bound.is_none() || targets.len() as u64 == n)).then_some((
            table,
            targets,
            if bound.is_some() { 0 } else { width },
        ))
    }

    /// End of a function that has no exception-table entry: last byte reachable without leaving it.
    fn leaf_end(&self, start: u32, tables: &HashMap<u32, (u32, &[u32])>) -> u32 {
        let (img, mut seen, mut stack, mut spans) = (self.img, HashSet::new(), vec![start], vec![]);
        while let Some(from) = stack.pop() {
            if !img.exec(from)
                || seen.contains(&from)
                || (from != start && self.starts.get(from))
                || from < start
            {
                continue;
            }
            let (mut dec, mut end) = (img.decoder(from), from);
            while dec.can_decode() {
                let ip = (dec.ip() - img.base) as u32;
                if ip != start && self.starts.get(ip) || !self.heads.get(ip) || !seen.insert(ip) {
                    break;
                }
                let i = dec.decode();
                end = ip + i.len() as u32;
                if i.op0_kind() == OpKind::NearBranch64 && i.flow_control() != FlowControl::Call {
                    stack.extend(img.rva(i.near_branch_target()));
                }
                if let Some(&(table, targets)) = tables.get(&ip) {
                    stack.extend(targets);
                    // A table between the code belongs to the function.
                    if img.exec(table) {
                        spans.push((table, table + 4 * targets.len() as u32));
                    }
                }
                if ends_flow(&i) || i.code() == Code::Int3 {
                    break;
                }
            }
            spans.push((from, end));
        }
        spans.sort_unstable();
        // Only the contiguous part (allowing alignment gaps) belongs to the main chunk.
        spans.iter().fold(start, |end, &(s, e)| if s <= end.saturating_add(15) { end.max(e) } else { end })
    }
}

pub struct Analysis {
    pub funcs: Vec<Range>,
    pub xrefs: Vec<Xref>,
    pub tables: Vec<(u32, u32, Vec<u32>)>,
    pub heads: Bits,
    pub unresolved: Vec<u32>,
    pub bad: usize,
    pub rel: Vec<(u32, u32)>,
}

pub fn analyze(img: &Image) -> Analysis {
    let t = Instant::now();
    let lap = |what: &str, n: usize| eprintln!("[{:7.3}s] {what}: {n}", t.elapsed().as_secs_f64());
    let ranges = pdata(img);
    lap("exception ranges", ranges.len());
    let mut rel = relocs(img);
    if rel.is_empty() {
        rel = scan_pointers(img);
    }
    lap("relocations", rel.len());
    let (heads, starts) = (Bits::new(img.size), Bits::new(img.size));
    ranges.par_iter().filter(|r| r.root == r.start).for_each(|r| {
        starts.set(r.start);
    });
    let cx = Ctx { img, ranges: &ranges, heads: &heads, starts: &starts };
    let mut extra: Vec<u32> = exports(img);
    let eh = eh_functions(img);
    lap("exception handlers", eh.len());
    let mut tables_of_code = guard_table(img);
    lap("guard table", tables_of_code.len());
    tables_of_code.extend(eh);
    extra.extend(tables_of_code.iter().map(|x| x.1).filter(|&t| cx.range(t).is_none()));
    if img.exec(img.entry) {
        extra.push(img.entry);
    }
    // A relocated pointer to code outside every known function is a leaf function (vtable slot, callback).
    extra.par_extend(rel.par_iter().map(|r| r.1).filter(|&t| img.exec(t) && cx.range(t).is_none()));
    let mut frontier: Vec<u32> = ranges.iter().map(|r| r.start).collect();
    frontier.append(&mut extra.clone());
    let (mut all, mut tables, mut unresolved) = (Out::default(), vec![], vec![]);
    let mut funcs;
    let mut ends = HashMap::new();
    loop {
        while !frontier.is_empty() {
            let mut o = frontier
                .par_iter()
                .fold(Out::default, |mut o, &s| {
                    cx.trace(s, &mut o);
                    o
                })
                .reduce(Out::default, Out::join);
            extra.par_extend(o.calls.par_iter().copied().filter(|&c| cx.range(c).is_none()));
            frontier = o.calls.par_iter().copied().filter(|&c| !heads.get(c)).collect();
            o.calls.clear();
            let found: Vec<_> = o.ijmps.par_iter().map(|&j| (j, cx.jump_table(j))).collect();
            o.ijmps.clear();
            // A table without a known size ends at the latest where the next one starts.
            let mut addrs: Vec<u32> = found
                .iter()
                .filter_map(|f| f.1.as_ref().map(|t| t.0))
                .chain(tables.iter().map(|t: &(u32, u32, Vec<u32>)| t.1))
                .collect();
            addrs.sort_unstable();
            for (j, f) in found {
                let Some((table, mut targets, guess)) = f else {
                    unresolved.push(j);
                    continue;
                };
                if guess != 0
                    && let Some(&next) = addrs.get(addrs.partition_point(|&a| a <= table))
                {
                    targets.truncate(((next - table) as usize / guess).max(1));
                }
                o.xrefs.extend(targets.iter().map(|&t| (j, t, Kind::Table)));
                frontier.extend(targets.iter().copied().filter(|&t| !heads.get(t)));
                tables.push((j, table, targets));
            }
            // Code whose address is taken, or that a function jumps out to, starts a function just like a call target.
            // Done after jump tables are known, because their addresses are taken in the same way.
            let known: HashSet<u32> = tables.iter().map(|t: &(u32, u32, Vec<u32>)| t.1).collect();
            let taken: Vec<u32> = o
                .xrefs
                .par_iter()
                .filter(|x| match x.2 {
                    Kind::Offset => {
                        img.exec(x.1) && cx.range(x.1).is_none() && !known.contains(&x.1) && cx.plausible(x.1)
                    }
                    Kind::Jump => cx.range(x.0).is_some() && img.exec(x.1) && cx.range(x.1).is_none(),
                    _ => false,
                })
                .map(|x| x.1)
                .collect();
            frontier.extend(taken.iter().copied().filter(|&t| !heads.get(t)));
            extra.extend(taken);
            frontier.par_sort_unstable();
            frontier.dedup();
            all = all.join(o);
            lap("round done, next frontier", frontier.len());
        }
        extra.par_sort_unstable();
        extra.dedup();
        extra.retain(|&s| heads.get(s) && cx.range(s).is_none());
        extra.iter().for_each(|&s| {
            starts.set(s);
        });
        funcs = ranges.clone();
        let by_jump: HashMap<u32, (u32, &[u32])> = tables.iter().map(|t| (t.0, (t.1, &t.2[..]))).collect();
        let new: Vec<_> = extra
            .par_iter()
            .filter(|s| !ends.contains_key(*s))
            .map(|&s| (s, cx.leaf_end(s, &by_jump)))
            .collect();
        ends.extend(new);
        funcs.extend(extra.iter().map(|&s| Range { start: s, end: ends[&s], root: s }));
        funcs.par_sort_unstable_by_key(|r| r.start);
        // Adjacent ranges of one function are one chunk.
        funcs.dedup_by(|b, a| {
            a.root == b.root && a.end == b.start && {
                a.end = b.end;
                true
            }
        });
        let table_at: HashSet<u32> = tables.iter().map(|t| t.1).collect();
        // Code nothing refers to: whatever decodes cleanly right behind the padding after a function.
        frontier = funcs
            .par_windows(2)
            .flat_map_iter(|w| {
                let (mut at, to, mut found) = (w[0].end, w[1].start, vec![]);
                // Walk the whole gap at once: each piece runs to the end of its straight-line flow.
                while at < to && to - at <= 0x10000 {
                    at += img
                        .at(at)
                        .iter()
                        .take((to - at) as usize)
                        .take_while(|&&b| b == 0xcc || b == 0x90)
                        .count() as u32;
                    // The gap can span a data section, whose bytes must not count as code even if they decode.
                    if at >= to
                        || !img.exec(at)
                        || heads.get(at)
                        || cx.range(at).is_some()
                        || table_at.contains(&at)
                    {
                        break;
                    }
                    let Some(end) = cx.flow_end(at) else { break };
                    found.push(at);
                    at = end;
                }
                found
            })
            .collect();
        lap("unreferenced code found", frontier.len());
        if frontier.is_empty() {
            break;
        }
        extra.extend(&frontier);
    }
    lap("function ranges", funcs.len());
    all.xrefs.extend(tables_of_code.iter().map(|&(a, t)| (a, t, Kind::Pointer)));
    all.xrefs.par_extend(rel.par_iter().map(|&(a, t)| (a, t, Kind::Pointer)));
    all.xrefs.par_sort_unstable();
    all.xrefs.dedup();
    tables.sort_unstable();
    unresolved.sort_unstable();
    lap("xrefs", all.xrefs.len());
    Analysis { funcs, xrefs: all.xrefs, tables, heads, unresolved, bad: all.bad.len(), rel }
}
