//! Queries over a finished analysis: whole-program search, and matching functions between two builds.
use crate::{Res, pe::Image};
use iced_x86::{FlowControl, Formatter, NasmFormatter, OpKind};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;

const MAX_HITS: usize = 100_000;

fn load(dir: &str, name: &str) -> Res<Vec<u32>> {
    let path = Path::new(dir).join(name);
    let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(data.as_chunks().0.iter().map(|&c| u32::from_le_bytes(c)).collect())
}

/// `48 8B ?? 05` into bytes, None matching anything.
fn pattern(q: &str) -> Option<Vec<Option<u8>>> {
    let v: Option<Vec<_>> =
        q.split_whitespace()
            .map(|t| {
                if t.bytes().all(|c| c == b'?') {
                    Some(None)
                } else {
                    u8::from_str_radix(t, 16).ok().map(Some)
                }
            })
            .collect();
    v.filter(|v| v.iter().any(Option::is_some))
}

fn number(q: &str) -> Option<u64> {
    let (neg, q) = q.strip_prefix('-').map_or((false, q), |q| (true, q));
    let n = q.strip_prefix("0x").map_or_else(|| q.parse().ok(), |h| u64::from_str_radix(h, 16).ok())?;
    Some(if neg { n.wrapping_neg() } else { n })
}

/// Sorted addresses matching `query`; kind is bytes, value (immediate or displacement) or text (disassembly).
pub fn find(img: &Image, dir: &str, kind: &str, query: &str) -> Res<Vec<u32>> {
    let mut hits: Vec<u32> = if kind == "bytes" {
        let p = pattern(query).ok_or("bad byte pattern")?;
        img.secs
            .par_iter()
            .flat_map(|s| {
                let d = img.at(s.va);
                (0..d.len().saturating_sub(p.len() - 1))
                    .into_par_iter()
                    .with_min_len(1 << 16)
                    .filter(|&i| p.iter().zip(&d[i..]).all(|(p, b)| p.is_none_or(|p| p == *b)))
                    .map(|i| s.va + i as u32)
                    .collect::<Vec<_>>()
            })
            .collect()
    } else {
        let value = if kind == "value" {
            Some(number(query).ok_or("bad number")?)
        } else if kind == "text" {
            None
        } else {
            return Err("kind must be bytes, value or text".into());
        };
        let needle = query.to_ascii_lowercase();
        load(dir, "heads.bin")?
            .par_chunks(1 << 12)
            .enumerate()
            .flat_map_iter(|(c, words)| {
                let (mut f, mut out, mut v) = (NasmFormatter::new(), String::new(), vec![]);
                f.options_mut().set_hex_prefix("0x");
                f.options_mut().set_hex_suffix("");
                f.options_mut().set_space_after_operand_separator(true);
                for (w, &bits) in words.iter().enumerate() {
                    let mut bits = bits;
                    while bits != 0 {
                        let rva = (((c << 12) + w) * 32) as u32 + bits.trailing_zeros();
                        bits &= bits - 1;
                        let i = img.decoder(rva).decode();
                        let hit = match value {
                            Some(n) => (0..i.op_count()).any(|k| match i.op_kind(k) {
                                OpKind::Memory => {
                                    i.memory_displacement64() == n && (n != 0 || i.memory_displ_size() != 0)
                                }
                                OpKind::NearBranch64 | OpKind::Register => false,
                                OpKind::Immediate8
                                | OpKind::Immediate16
                                | OpKind::Immediate32
                                | OpKind::Immediate64
                                | OpKind::Immediate8to16
                                | OpKind::Immediate8to32
                                | OpKind::Immediate8to64
                                | OpKind::Immediate32to64 => i.immediate(k) == n,
                                _ => false,
                            }),
                            None => {
                                out.clear();
                                f.format(&i, &mut out);
                                out.contains(&needle)
                            }
                        };
                        if hit {
                            v.push(rva);
                        }
                    }
                }
                v
            })
            .collect()
    };
    hits.par_sort_unstable();
    hits.truncate(MAX_HITS);
    Ok(hits)
}

struct Func {
    start: u32,
    shape: u64,
    count: u32,
    calls: Vec<u32>,
}

/// Fingerprints that ignore addresses, which move between builds, but keep everything else.
fn fingerprints(img: &Image, dir: &str) -> Res<Vec<Func>> {
    let (f, heads, strs) = (load(dir, "funcs.bin")?, load(dir, "heads.bin")?, load(dir, "strings.bin")?);
    let strs: HashMap<u32, u32> = strs.as_chunks().0.iter().map(|&[at, len, _]| (at, len)).collect();
    let head = |a: u32| heads.get((a / 32) as usize).is_some_and(|w| w >> (a % 32) & 1 != 0);
    Ok(f.par_chunks_exact(3)
        .filter(|f| f[0] == f[2])
        .map(|f| {
            let (mut h, mut out) =
                (DefaultHasher::new(), Func { start: f[0], shape: 0, count: 0, calls: vec![] });
            for a in (f[0]..f[1]).filter(|&a| head(a)) {
                let i = img.decoder(a).decode();
                out.count += 1;
                i.code().hash(&mut h);
                for k in 0..i.op_count() {
                    match i.op_kind(k) {
                        OpKind::Register => i.op_register(k).hash(&mut h),
                        OpKind::NearBranch64 => {
                            let t = i.near_branch_target().wrapping_sub(img.base) as u32;
                            if i.flow_control() == FlowControl::Call {
                                out.calls.push(t);
                            } else if t >= f[0] && t < f[1] {
                                (t - f[0]).hash(&mut h);
                            }
                        }
                        OpKind::Memory if i.is_ip_rel_memory_operand() => {
                            let t = i.ip_rel_memory_address().wrapping_sub(img.base) as u32;
                            if let Some(&n) = strs.get(&t) {
                                img.at(t).get(..n as usize).hash(&mut h);
                            }
                        }
                        OpKind::Memory => {
                            (i.memory_base(), i.memory_index(), i.memory_index_scale()).hash(&mut h);
                            // Large displacements from a register are image offsets, which move.
                            if (i.memory_displacement64() as i64).unsigned_abs() < 0x10_0000 {
                                i.memory_displacement64().hash(&mut h);
                            }
                        }
                        _ => i.immediate(k).hash(&mut h),
                    }
                }
            }
            out.shape = h.finish();
            out
        })
        .collect())
}

/// (old, new, how) for functions taken to be the same: both have the same unique fingerprint, or a matched pair
/// calls them at the same place.
pub fn matches(old: &Image, old_dir: &str, new: &Image, new_dir: &str) -> Res<Vec<(u32, u32, &'static str)>> {
    let (a, b) = rayon::join(
        || fingerprints(old, old_dir).map_err(|e| e.to_string()),
        || fingerprints(new, new_dir).map_err(|e| e.to_string()),
    );
    let (a, b) = (a?, b?);
    let unique = |v: &[Func]| {
        let mut m: HashMap<u64, Option<usize>> = HashMap::new();
        for (i, f) in v.iter().enumerate().filter(|f| f.1.count >= 5) {
            m.entry(f.shape).and_modify(|x| *x = None).or_insert(Some(i));
        }
        m
    };
    let (ua, ub) = rayon::join(|| unique(&a), || unique(&b));
    let (ia, ib): (HashMap<u32, usize>, HashMap<u32, usize>) = (
        a.iter().enumerate().map(|(i, f)| (f.start, i)).collect(),
        b.iter().enumerate().map(|(i, f)| (f.start, i)).collect(),
    );
    let mut fwd: HashMap<usize, (usize, &'static str)> =
        ua.iter().filter_map(|(h, i)| Some(((*i)?, ((*ub.get(h)?)?, "fingerprint")))).collect();
    let mut used: HashSet<usize> = fwd.values().map(|v| v.0).collect();
    let mut todo: Vec<(usize, usize)> = fwd.iter().map(|(a, b)| (*a, b.0)).collect();
    todo.sort_unstable();
    while !todo.is_empty() {
        // Callees of a matched pair correspond by position. Drop any function for which callers disagree.
        let mut votes: HashMap<usize, Option<usize>> = HashMap::new();
        for (x, y) in todo.drain(..) {
            if a[x].calls.len() != b[y].calls.len() {
                continue;
            }
            for (p, q) in a[x].calls.iter().zip(&b[y].calls) {
                if let (Some(&p), Some(&q)) = (ia.get(p), ib.get(q)) {
                    votes
                        .entry(p)
                        .and_modify(|v| {
                            if *v != Some(q) {
                                *v = None
                            }
                        })
                        .or_insert(Some(q));
                }
            }
        }
        let mut claimed: HashMap<usize, u32> = HashMap::new();
        votes.values().flatten().for_each(|q| *claimed.entry(*q).or_default() += 1);
        for (p, q) in votes {
            let Some(q) = q else { continue };
            if claimed[&q] == 1 && !fwd.contains_key(&p) && used.insert(q) {
                fwd.insert(p, (q, "called by match"));
                todo.push((p, q));
            }
        }
        todo.sort_unstable();
    }
    let mut v: Vec<_> = fwd.into_iter().map(|(x, (y, how))| (a[x].start, b[y].start, how)).collect();
    v.sort_unstable();
    Ok(v)
}
