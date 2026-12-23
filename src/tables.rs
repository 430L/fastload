//! What the file says about itself: exception data, relocations, imports, exports, RTTI and strings.
use crate::analysis::{Kind, Xref};
use crate::pe::{Image, rd, rd16, rd32};
use rayon::prelude::*;
use std::collections::HashSet;

/// One exception-table range; `root` is the primary function it is chained to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Range {
    pub start: u32,
    pub end: u32,
    pub root: u32,
}

/// What follows the unwind codes of the entry `u` at `info`: the chained entry or the exception handler.
fn after_unwind_codes(info: u32, u: &[u8]) -> Option<u32> {
    Some(info + 4 + 2 * ((*u.get(2)? as u32 + 1) & !1))
}

fn unwind_root(img: &Image, mut start: u32, mut info: u32) -> u32 {
    for _ in 0..32 {
        let entry = if info & 1 != 0 {
            info & !1
        } else {
            let u = img.at(info);
            match after_unwind_codes(info, u) {
                Some(at) if (u[0] >> 3) & 4 != 0 => at,
                _ => return start,
            }
        };
        let e = img.at(entry);
        match (rd32(e, 0), rd32(e, 8)) {
            (Some(s), Some(i)) => (start, info) = (s, i),
            _ => return start,
        }
    }
    start
}

/// The exception table: one range for nearly every function that is not a leaf.
pub fn pdata(img: &Image) -> Vec<Range> {
    let (rva, size) = img.dir(3);
    let d = img.at(rva);
    let mut v: Vec<_> = d[..d.len().min(size as usize)]
        .par_chunks_exact(12)
        .filter_map(|e| {
            let (start, end, info) = (rd32(e, 0)?, rd32(e, 4)?, rd32(e, 8)?);
            (start < end && img.exec(start) && img.exec(end - 1)).then(|| Range {
                start,
                end,
                root: unwind_root(img, start, info),
            })
        })
        .collect();
    v.par_sort_unstable_by_key(|r| (r.start, r.end, r.root));
    v.dedup_by_key(|r| r.start);
    v
}

/// Compressed unsigned number of the C++ exception tables: the low bits of the first byte give the length.
pub fn eh_uint(d: &[u8], o: &mut usize) -> Option<u32> {
    let b = *d.get(*o)?;
    let (len, shift) = match b & 15 {
        x if x & 1 == 0 => (1, 1),
        x if x & 3 == 1 => (2, 2),
        x if x & 7 == 3 => (3, 3),
        7 => (4, 4),
        _ => (5, 0),
    };
    let v = if len == 5 {
        rd32(d, *o + 1)?
    } else {
        (0..len).try_fold(0u32, |v, i| Some(v | (*d.get(*o + i)? as u32) << (8 * i)))? >> shift
    };
    *o += len;
    Some(v)
}

/// Cleanup, catch and filter handlers named by one function's exception data. None if the data is of another kind.
fn handlers(img: &Image, data: u32, start: u32, end: u32) -> Option<Vec<(u32, u32)>> {
    let d = img.at(data);
    let first = rd32(d, 0)?;
    // SEH scope table: count, then (begin, end, filter, target); a filter of 1 means "always".
    let scopes = || {
        (1..=512)
            .contains(&first)
            .then(|| {
                (0..first as usize)
                    .map(|i| {
                        let f = |k: usize| rd32(d, 4 + 16 * i + 4 * k);
                        let (b, e, h, t) = (f(0)?, f(1)?, f(2)?, f(3)?);
                        (b >= start
                            && b <= e
                            && e <= end
                            && (h <= 1 || img.exec(h))
                            && (t == 0 || img.exec(t)))
                        .then_some((data + 12 + 16 * i as u32, h))
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .flatten()
    };
    if let Some(v) = scopes() {
        return Some(v.into_iter().filter(|h| h.1 > 1).collect());
    }
    let info = img.at(first);
    let mut out = vec![];
    if matches!(rd32(info, 0)? & 0x1fff_ffff, 0x1993_0520..=0x1993_0522) {
        let f = |o| rd32(info, o);
        let (at, unwind) = (f(8)?, img.at(f(8)?));
        for i in 0..f(4)?.min(65536) as usize {
            out.push((at.wrapping_add(8 * i as u32 + 4), rd32(unwind, 8 * i + 4)?));
        }
        let tries = img.at(f(16)?);
        for i in 0..f(12)?.min(65536) as usize {
            let at = rd32(tries, 20 * i + 16)?;
            let catches = img.at(at);
            for k in 0..rd32(tries, 20 * i + 12)?.min(1024) as usize {
                out.push((at.wrapping_add(20 * k as u32 + 12), rd32(catches, 20 * k + 12)?));
            }
        }
    } else {
        let head = *info.first()?;
        if head & 0xc0 != 0 || head & 0x38 == 0 {
            return None;
        }
        let mut o = 1;
        if head & 4 != 0 {
            eh_uint(info, &mut o)?;
        }
        let mut table = |bit: u8| {
            if head & bit != 0 {
                let t = rd32(info, o);
                o += 4;
                t.map(Some)
            } else {
                Some(None)
            }
        };
        let (unwind, tries) = (table(8)?, table(16)?);
        if let Some(t) = unwind {
            let (u, mut o) = (img.at(t), 0);
            for _ in 0..eh_uint(u, &mut o)?.min(65536) {
                let kind = eh_uint(u, &mut o)? & 3;
                if kind != 0 {
                    out.push((t + o as u32, rd32(u, o)?));
                    o += 4;
                }
                if kind == 1 || kind == 2 {
                    eh_uint(u, &mut o)?;
                }
            }
        }
        if let Some(t) = tries {
            let (u, mut o) = (img.at(t), 0);
            for _ in 0..eh_uint(u, &mut o)?.min(65536) {
                for _ in 0..3 {
                    eh_uint(u, &mut o)?;
                }
                let at = rd32(u, o)?;
                let (c, mut p) = (img.at(at), 0);
                o += 4;
                for _ in 0..eh_uint(c, &mut p)?.min(1024) {
                    let h = *c.get(p)?;
                    p += 1;
                    if h & 1 != 0 {
                        eh_uint(c, &mut p)?;
                    }
                    if h & 2 != 0 {
                        p += 4;
                    }
                    if h & 4 != 0 {
                        eh_uint(c, &mut p)?;
                    }
                    out.push((at + p as u32, rd32(c, p)?));
                    p += 4;
                    for _ in 0..(h >> 4 & 3) {
                        if h & 8 != 0 {
                            p += 4;
                        } else {
                            eh_uint(c, &mut p)?;
                        }
                    }
                }
            }
        }
    }
    out.retain(|h| h.1 != 0);
    out.iter().all(|h| img.exec(h.1)).then_some(out)
}

/// Control Flow Guard's list of valid call targets, from the load configuration.
pub fn guard_table(img: &Image) -> Vec<(u32, u32)> {
    let c = img.at(img.dir(10).0);
    let q = |o| rd::<8>(c, o).map(u64::from_le_bytes);
    let (Some(size), Some(table), Some(n), Some(flags)) = (rd32(c, 0), q(128), q(136), rd32(c, 144)) else {
        return vec![];
    };
    let Some(at) = img.rva(table).filter(|_| img.dir(10).0 != 0 && size >= 148) else { return vec![] };
    let (d, step) = (img.at(at), 4 + (flags >> 28) as usize);
    (0..n as usize)
        .map_while(|i| rd32(d, step * i).map(|t| (at + (step * i) as u32, t)))
        .filter(|x| img.exec(x.1))
        .collect()
}

/// (location, target) for every handler and split function part named by the exception data.
pub fn eh_functions(img: &Image) -> Vec<(u32, u32)> {
    let (rva, size) = img.dir(3);
    let d = img.at(rva);
    d[..d.len().min(size as usize)]
        .par_chunks_exact(12)
        .filter_map(|e| {
            let (start, end, info) = (rd32(e, 0)?, rd32(e, 4)?, rd32(e, 8)?);
            let u = img.at(info);
            if info & 3 != 0 {
                return None;
            }
            if (*u.first()? >> 3) & 4 != 0 {
                // part of a split function: names the entry it continues
                let at = after_unwind_codes(info, u)?;
                return Some(vec![(at, rd32(img.at(at), 0).filter(|&t| img.exec(t))?)]);
            }
            if (u[0] >> 3) & 3 == 0 {
                return None;
            }
            let at = after_unwind_codes(info, u)?;
            let handler = rd32(img.at(at), 0).filter(|&h| img.exec(h)).map(|h| (at, h));
            Some(
                handlers(img, at + 4, start, end)
                    .unwrap_or_default()
                    .into_iter()
                    .chain(handler)
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect()
}

/// Exported code addresses.
pub fn exports(img: &Image) -> Vec<u32> {
    let (rva, size) = img.dir(0);
    if rva == 0 {
        return vec![];
    }
    let d = img.at(rva);
    let (Some(n), Some(t)) = (rd32(d, 20), rd32(d, 28)) else { return vec![] };
    let t = img.at(t);
    // An address inside the export directory is a forwarder string, not code.
    (0..n as usize)
        .map_while(|i| rd32(t, 4 * i))
        .filter(|&f| img.exec(f) && !(f >= rva && f - rva < size))
        .collect()
}

/// (location, target) for every 64-bit base relocation.
pub fn relocs(img: &Image) -> Vec<(u32, u32)> {
    let (rva, size) = img.dir(5);
    let mut d = img.at(rva);
    d = &d[..d.len().min(size as usize)];
    let mut blocks = vec![];
    while let (Some(page), Some(len)) = (rd32(d, 0), rd32(d, 4)) {
        let len = len as usize;
        if len < 8 || len > d.len() {
            break;
        }
        blocks.push((page, &d[8..len]));
        d = &d[len..];
    }
    blocks
        .par_iter()
        .flat_map_iter(|&(page, b)| {
            b.as_chunks().0.iter().filter_map(move |&e| {
                let e = u16::from_le_bytes(e);
                if e >> 12 != 10 {
                    return None;
                }
                let at = page.checked_add((e & 0xfff) as u32)?;
                Some((at, img.rva(rd(img.at(at), 0).map(u64::from_le_bytes)?)?))
            })
        })
        .collect()
}

/// NUL-terminated text at `rva`: (byte length including the terminator, is UTF-16). At least five characters.
fn text_at(img: &Image, rva: u32) -> Option<(u32, bool)> {
    let d = img.at(rva);
    let ok = |c: u8| matches!(c, 0x20..=0x7e | b'\t' | b'\n' | b'\r');
    let n = d.iter().take_while(|&&c| ok(c)).count();
    if n >= 5 && d.get(n) == Some(&0) {
        return Some((n as u32 + 1, false));
    }
    let n = d.as_chunks::<2>().0.iter().take_while(|c| ok(c[0]) && c[1] == 0).count();
    (n >= 5 && d.get(2 * n..2 * n + 2) == Some(&[0, 0])).then_some((2 * n as u32 + 2, true))
}

/// Strings that something refers to; a reference into the middle of another string is not a new one.
pub fn strings(img: &Image, xrefs: &[Xref], rtti: &[(u32, String)]) -> Vec<(u32, u32, bool)> {
    let mut t: Vec<u32> = xrefs
        .par_iter()
        .filter(|x| matches!(x.2, Kind::Offset | Kind::Pointer | Kind::Read) && !img.exec(x.1))
        .map(|x| x.1)
        .collect();
    t.extend(rtti.iter().filter(|r| r.1.starts_with("??_R0")).map(|r| r.0 + 16));
    t.par_sort_unstable();
    t.dedup();
    let mut v: Vec<_> = t.par_iter().filter_map(|&a| text_at(img, a).map(|(n, w)| (a, n, w))).collect();
    let mut end = 0;
    v.retain(|&(a, n, _)| {
        let keep = a >= end;
        if keep {
            end = a + n;
        }
        keep
    });
    v
}

fn cstr(img: &Image, rva: u32) -> Option<String> {
    let d = img.at(rva);
    let n = d.iter().take(4096).position(|&c| c == 0)?;
    (n > 0 && d[..n].iter().all(|c| c.is_ascii_graphic()))
        .then(|| String::from_utf8_lossy(&d[..n]).into_owned())
}

/// Names of functions that are usually imported by their fixed, documented ordinals.
fn ordinal_name(module: &str, ord: u64) -> Option<&'static str> {
    const WINSOCK: [&str; 23] = [
        "accept",
        "bind",
        "closesocket",
        "connect",
        "getpeername",
        "getsockname",
        "getsockopt",
        "htonl",
        "htons",
        "ioctlsocket",
        "inet_addr",
        "inet_ntoa",
        "listen",
        "ntohl",
        "ntohs",
        "recv",
        "recvfrom",
        "select",
        "send",
        "sendto",
        "setsockopt",
        "shutdown",
        "socket",
    ];
    Some(match (module.to_ascii_lowercase().as_str(), ord) {
        ("ws2_32.dll", 1..=23) => WINSOCK[ord as usize - 1],
        ("ws2_32.dll", 51) => "gethostbyaddr",
        ("ws2_32.dll", 52) => "gethostbyname",
        ("ws2_32.dll", 57) => "gethostname",
        ("ws2_32.dll", 111) => "WSAGetLastError",
        ("ws2_32.dll", 112) => "WSASetLastError",
        ("ws2_32.dll", 115) => "WSAStartup",
        ("ws2_32.dll", 116) => "WSACleanup",
        ("ws2_32.dll", 151) => "__WSAFDIsSet",
        ("oleaut32.dll", 2) => "SysAllocString",
        ("oleaut32.dll", 4) => "SysAllocStringLen",
        ("oleaut32.dll", 6) => "SysFreeString",
        ("oleaut32.dll", 7) => "SysStringLen",
        ("oleaut32.dll", 8) => "VariantInit",
        ("oleaut32.dll", 9) => "VariantClear",
        ("oleaut32.dll", 10) => "VariantCopy",
        ("oleaut32.dll", 12) => "VariantChangeType",
        ("oleaut32.dll", 15) => "SafeArrayCreate",
        ("oleaut32.dll", 16) => "SafeArrayDestroy",
        ("oleaut32.dll", 19) => "SafeArrayGetUBound",
        ("oleaut32.dll", 20) => "SafeArrayGetLBound",
        ("oleaut32.dll", 23) => "SafeArrayAccessData",
        ("oleaut32.dll", 24) => "SafeArrayUnaccessData",
        ("oleaut32.dll", 25) => "SafeArrayGetElement",
        ("oleaut32.dll", 26) => "SafeArrayPutElement",
        ("oleaut32.dll", 200) => "GetErrorInfo",
        ("oleaut32.dll", 201) => "SetErrorInfo",
        ("oleaut32.dll", 411) => "SafeArrayCreateVector",
        _ => return None,
    })
}

/// (address, module, ordinal if imported by number, name) of every import slot, normal and delay-loaded.
pub fn imports(img: &Image) -> Vec<(u32, String, Option<u64>, String)> {
    let mut v = vec![];
    // (directory, descriptor size, offsets of: module name, name table, address table)
    for (dir, size, name, int, iat) in [(1, 20, 12, 0, 16), (13, 32, 4, 16, 12)] {
        let d = img.at(img.dir(dir).0);
        if img.dir(dir).0 == 0 {
            continue;
        }
        for e in d.chunks_exact(size) {
            let f = |o| rd32(e, o).unwrap_or(0);
            let (Some(module), true) = (cstr(img, f(name)), f(iat) != 0) else { break };
            let names = img.at(if f(int) != 0 { f(int) } else { f(iat) });
            // A damaged table can repeat the same names endlessly; there is no room for more slots than this.
            for i in 0..(img.size as usize / 8).saturating_sub(v.len()) {
                let Some(t) = rd::<8>(names, 8 * i).map(u64::from_le_bytes).filter(|&t| t != 0) else {
                    break;
                };
                let ordinal = (t >> 63 != 0).then_some(t & 0xffff);
                let n = if let Some(o) = ordinal {
                    let numbered = || format!("{}_{o}", module.trim_end_matches(".dll"));
                    ordinal_name(&module, o).map_or_else(numbered, String::from)
                } else {
                    match cstr(img, (t as u32).wrapping_add(2)) {
                        Some(n) => n,
                        None => break,
                    }
                };
                v.push((f(iat).wrapping_add(8 * i as u32), module.clone(), ordinal, n));
            }
        }
    }
    v
}

/// (address, name) of every export that has a name.
pub fn export_names(img: &Image) -> Vec<(u32, String)> {
    let d = img.at(img.dir(0).0);
    let f = |o| rd32(d, o).unwrap_or(0);
    let (funcs, names, ords) = (img.at(f(28)), img.at(f(32)), img.at(f(36)));
    (0..(f(24) as usize).min(ords.len() / 2))
        .filter_map(|i| {
            Some((rd32(funcs, 4 * rd16(ords, 2 * i)? as usize)?, cstr(img, rd32(names, 4 * i)?)?))
        })
        .collect()
}

/// Number encoding used in MSVC decorated names.
pub fn mangle(n: i32) -> String {
    let (sign, v) = (if n < 0 { "?" } else { "" }, n.unsigned_abs());
    if v == 0 {
        return "A@".into();
    }
    if v <= 10 {
        return format!("{sign}{}", v - 1);
    }
    let hex: String =
        format!("{v:x}").chars().map(|c| (b'A' + c.to_digit(16).unwrap() as u8) as char).collect();
    format!("{sign}{hex}@")
}

/// Decorated names of MSVC RTTI structures and vftables, found through relocated pointers.
pub fn rtti(img: &Image, rel: &[(u32, u32)]) -> Vec<(u32, String)> {
    let class = |td: u32| cstr(img, td.wrapping_add(16)).filter(|n| n.starts_with(".?A") && n.len() > 5);
    let mut v: Vec<(u32, String)> = rel
        .par_iter()
        .flat_map_iter(|&(at, col)| {
            let (c, mut o) = (img.at(col), vec![]);
            // A complete object locator starts with signature 1 and holds its own address.
            if rd32(c, 0) != Some(1) || rd32(c, 20) != Some(col) {
                return o;
            }
            let (Some(td), Some(chd)) = (rd32(c, 12), rd32(c, 16)) else { return o };
            let Some(raw) = class(td) else { return o };
            let name = &raw[4..];
            o.push((col, format!("??_R4{name}6B@")));
            o.push((at + 8, format!("??_7{name}6B@")));
            // Base classes without a vftable of their own are only reachable through the hierarchy.
            let (mut todo, mut seen) = (vec![(td, chd)], HashSet::new());
            while let Some((td, chd)) = todo.pop() {
                let Some(raw) = class(td).filter(|_| seen.insert(chd)) else { continue };
                o.push((td, format!("??_R0{}@8", &raw[1..])));
                o.push((chd, format!("??_R3{}8", &raw[4..])));
                let h = img.at(chd);
                let (Some(n), Some(bases)) = (rd32(h, 8), rd32(h, 12)) else { continue };
                o.push((bases, format!("??_R2{}8", &raw[4..])));
                for i in 0..n.min(1024) as usize {
                    let Some(b) = rd32(img.at(bases), 4 * i) else { break };
                    let d = img.at(b);
                    let f = |x| rd32(d, x).unwrap_or(0) as i32;
                    let Some(c) = class(f(0) as u32) else { continue };
                    o.push((
                        b,
                        format!(
                            "??_R1{}{}{}{}{}8",
                            mangle(f(8)),
                            mangle(f(12)),
                            mangle(f(16)),
                            mangle(f(20)),
                            &c[4..]
                        ),
                    ));
                    if f(20) & 0x40 != 0 {
                        todo.push((f(0) as u32, f(24) as u32));
                    }
                }
            }
            o
        })
        .collect();
    v.par_sort_unstable();
    v.dedup_by_key(|x| x.0);
    v
}

/// Memory dumps often have no relocations: take every aligned value in a data section that points into the image.
pub fn scan_pointers(img: &Image) -> Vec<(u32, u32)> {
    img.secs
        .iter()
        .filter(|s| !s.exec)
        .flat_map(|s| {
            img.at(s.va)
                .par_chunks_exact(8)
                .enumerate()
                .filter_map(|(i, c)| {
                    Some((
                        s.va + 8 * i as u32,
                        img.rva(u64::from_le_bytes(c.try_into().unwrap())).filter(|&t| t >= 0x1000)?,
                    ))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Memory dumps can mark data sections executable too (the exception table shows it): then only sections holding
/// known functions count as code.
pub fn fix_dump_sections(img: &mut Image) {
    if !img.exec(img.dir(3).0) {
        return;
    }
    let starts: Vec<u32> = pdata(img).iter().map(|r| r.start).chain([img.entry]).collect();
    if starts.len() < 2 {
        return;
    }
    for s in &mut img.secs {
        s.exec &= starts.iter().any(|&a| a >= s.va && a - s.va < s.vsize);
    }
}
