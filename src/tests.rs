use crate::analysis::*;
use crate::pe::*;
use crate::tables::*;

#[test]
fn switch_cases_belong_to_a_function_without_exception_entry() {
    let mut d = vec![0xccu8; 0x100];
    d[..5].copy_from_slice(&[0x83, 0xf9, 0x01, 0x77, 0x2b]); // cmp ecx,1; ja 0x30
    d[5..12].copy_from_slice(&[0x48, 0x8d, 0x15, 0x0c, 0, 0, 0]); // lea rdx,[0x18]
    d[12..21].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x18..0x20].copy_from_slice(&[0x08, 0, 0, 0, 0x10, 0, 0, 0]); // table: 0x20, 0x28
    for a in [0x20, 0x28, 0x30] {
        d[a] = 0xc3;
    }
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x100,
        entry: 0,
        dirs: vec![],
        secs: vec![Section { va: 0, vsize: 0x100, raw: 0, rsize: 0x100, exec: true }],
        memory: false,
    };
    assert_eq!(analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(), vec![(0, 0x31)]);
}
#[test]
fn finds_unreferenced_code_behind_padding() {
    let mut d = vec![0xccu8; 0x200];
    d[0] = 0xc3;
    d[0x10..0x15].copy_from_slice(&[0x48, 0x8d, 0x4a, 0x30, 0xc3]); // lea rcx,[rdx+0x30]; ret
    d[0x20..0x24].copy_from_slice(&[0, 0, 0, 0]); // data, not code
    d[0x30] = 0xc3;
    d[0x100..0x118].copy_from_slice(&[
        0, 0, 0, 0, 1, 0, 0, 0, 0x20, 1, 0, 0, 0x30, 0, 0, 0, 0x31, 0, 0, 0, 0x20, 1, 0, 0,
    ]);
    d[0x120] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 24)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(
        analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(),
        vec![(0, 1), (0x10, 0x15), (0x30, 0x31)]
    );
}
#[test]
fn reads_compressed_exception_numbers() {
    for (bytes, want) in
        [(&[0x0au8][..], 5), (&[0x01, 0x04], 256), (&[0x03, 0x00, 0x02], 16384), (&[0x0f, 1, 0, 0, 0], 1)]
    {
        let mut o = 0;
        assert_eq!((eh_uint(bytes, &mut o), o), (Some(want), bytes.len()));
    }
}
#[test]
fn mangles_numbers() {
    assert_eq!([0, 1, 10, 64, -1].map(mangle), ["A@", "0", "9", "EA@", "?0"]);
}
#[test]
fn bound_check_in_the_block_that_jumps_here() {
    let mut d = vec![0xccu8; 0x200];
    d[..6].copy_from_slice(&[0x83, 0xf9, 0x01, 0x76, 0x1b, 0xc3]); // cmp ecx,1; jbe 0x20; ret
    d[0x20..0x27].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf9, 0, 0, 0]); // lea rdx,[0x120]
    d[0x27..0x30].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x40] = 0xc3;
    d[0x50] = 0xc3;
    d[0x100..0x10c].copy_from_slice(&[0, 0, 0, 0, 0x60, 0, 0, 0, 0x10, 1, 0, 0]);
    d[0x110] = 1;
    for (i, t) in [0x40, 0x50, 0x50i32].iter().enumerate() {
        d[0x120 + 4 * i..0x124 + 4 * i].copy_from_slice(&(t - 0x120).to_le_bytes());
    }
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 12)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(analyze(&img).tables, vec![(0x2e, 0x120, vec![0x40, 0x50])]);
}
#[test]
fn address_taken_and_tail_jump_start_functions() {
    let mut d = vec![0xccu8; 0x200];
    d[..7].copy_from_slice(&[0x48, 0x8d, 0x05, 0x39, 0, 0, 0]); // lea rax,[0x40]
    d[7..12].copy_from_slice(&[0xe9, 0x54, 0, 0, 0]); // jmp 0x60
    d[0x40] = 0xc3;
    d[0x60] = 0xc3;
    d[0x100..0x10c].copy_from_slice(&[0, 0, 0, 0, 0x0c, 0, 0, 0, 0x10, 1, 0, 0]); // exception entry 0..0xc
    d[0x110] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x100, 12)],
        secs: vec![sec(0, true), sec(0x100, false)],
        memory: false,
    };
    assert_eq!(
        analyze(&img).funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(),
        vec![(0, 0xc), (0x40, 0x41), (0x60, 0x61)]
    );
}
#[test]
fn follows_calls_and_jump_table() {
    let mut d = vec![0xccu8; 0x200];
    // 0x00: cmp ecx,1; ja 0x40; lea rdx,[rip->0x100]; movsxd rax,[rdx+rcx*4]; add rax,rdx; jmp rax
    d[..5].copy_from_slice(&[0x83, 0xf9, 0x01, 0x77, 0x3b]);
    d[5..12].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf4, 0, 0, 0]);
    d[12..21].copy_from_slice(&[0x48, 0x63, 0x04, 0x8a, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
    d[0x40] = 0xc3;
    d[0x50..0x56].copy_from_slice(&[0xe8, 0x2b, 0, 0, 0, 0xc3]); // case 0: call 0x80; ret
    d[0x60] = 0xc3; // case 1
    d[0x80] = 0xc3; // callee, reachable only through case 0
    d[0x100..0x104].copy_from_slice(&(-0xb0i32).to_le_bytes());
    d[0x104..0x108].copy_from_slice(&(-0xa0i32).to_le_bytes());
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs: vec![],
        secs: vec![Section { va: 0, vsize: 0x200, raw: 0, rsize: 0x200, exec: true }],
        memory: false,
    };
    let a = analyze(&img);
    assert_eq!(a.tables, vec![(0x13, 0x100, vec![0x50, 0x60])]);
    assert!(a.xrefs.contains(&(0x50, 0x80, Kind::Call)));
    assert_eq!(a.funcs.iter().map(|f| (f.start, f.end)).collect::<Vec<_>>(), vec![(0, 0x15), (0x80, 0x81)]);
    assert_eq!(a.heads.count(), 11);
}

#[test]
fn data_between_code_sections_is_not_code() {
    // The gap between the functions at 0 and 0x200 leads through a data section starting with a valid `ret`.
    let mut d = vec![0xccu8; 0x300];
    d[0] = 0xc3;
    d[0x100] = 0xc3;
    d[0x200] = 0xc3;
    let entries = [0u32, 0x100, 0x180, 0x200, 0x201, 0x180];
    for (i, v) in entries.iter().enumerate() {
        d[0x110 + 4 * i..0x114 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    d[0x180] = 1;
    let sec = |va, exec| Section { va, vsize: 0x100, raw: va, rsize: 0x100, exec };
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x300,
        entry: 0,
        dirs: vec![(0, 0), (0, 0), (0, 0), (0x110, 24)],
        secs: vec![sec(0, true), sec(0x100, false), sec(0x200, true)],
        memory: false,
    };
    assert_eq!(analyze(&img).funcs.iter().map(|f| f.start).collect::<Vec<_>>(), vec![0, 0x200]);
}

#[test]
fn reads_imports_by_name_and_by_number() {
    let mut d = vec![0u8; 0x200];
    let mut put = |at: usize, v: &[u32]| {
        for (i, v) in v.iter().enumerate() {
            d[at + 4 * i..][..4].copy_from_slice(&v.to_le_bytes());
        }
    };
    put(0x20, &[0x100, 0, 0, 0xc0, 0x180]); // names, -, -, module, addresses; then an empty entry
    put(0x80, &[1, 0xd0, 0, 0x1a0, 0x120]); // delayed: attributes, module, -, addresses, names
    put(0x100, &[0xe0, 0, 3, 1 << 31, 99, 1 << 31]);
    put(0x120, &[9, 1 << 31]);
    for (at, text) in [(0xc0, "WS2_32.dll"), (0xd0, "late.dll"), (0xe2, "alpha")] {
        d[at..at + text.len()].copy_from_slice(text.as_bytes());
    }
    let mut dirs = vec![(0, 0); 16];
    (dirs[1], dirs[13]) = ((0x20, 40), (0x80, 64));
    let img = Image {
        data: &d,
        base: 0x1_4000_0000,
        size: 0x200,
        entry: 0,
        dirs,
        secs: vec![Section { va: 0, vsize: 0x200, raw: 0, rsize: 0x200, exec: false }],
        memory: false,
    };
    let row = |at, module: &str, ordinal, name: &str| (at, module.to_string(), ordinal, name.to_string());
    assert_eq!(
        imports(&img),
        vec![
            row(0x180, "WS2_32.dll", None, "alpha"),
            row(0x188, "WS2_32.dll", Some(3), "closesocket"),
            row(0x190, "WS2_32.dll", Some(99), "WS2_32_99"),
            row(0x1a0, "late.dll", Some(9), "late_9"),
        ]
    );
}

/// Everything the program does with an untrusted file, except writing the results.
fn run_all(data: &[u8]) -> bool {
    let Ok(img) = crate::image(data) else { return false };
    let a = analyze(&img);
    let names = rtti(&img, &a.rel);
    strings(&img, &a.xrefs, &names);
    imports(&img);
    export_names(&img);
    true
}

fn system_file(name: &str) -> Vec<u8> {
    let root = std::env::var("SystemRoot").unwrap_or("C:\\Windows".into());
    std::fs::read(format!("{root}\\System32\\{name}")).unwrap()
}

#[test]
fn rejects_what_is_not_an_x64_pe() {
    let good = system_file("version.dll");
    assert!(run_all(&good));
    let pe = rd32(&good, 60).unwrap() as usize;
    let with = |at: usize, v: &[u8]| {
        let mut d = good.clone();
        d[at..at + v.len()].copy_from_slice(v);
        d
    };
    for bad in [
        vec![],
        b"MZ".to_vec(),
        b"just some text, long enough to hold a header ".repeat(20),
        good[..pe + 60].to_vec(),
        with(60, &u32::MAX.to_le_bytes()),     // header outside the file
        with(pe + 4, &0x14cu16.to_le_bytes()), // 32-bit
        with(pe + 6, &u16::MAX.to_le_bytes()), // more sections than the file has room for
        with(pe + 24 + 24, &u64::MAX.to_le_bytes()), // image base at the end of the address space
        with(pe + 24 + 56, &u32::MAX.to_le_bytes()), // image larger than 2 GB
    ] {
        assert!(!run_all(&bad));
    }
    // Sections reaching beyond the stated image size used to crash.
    assert!(run_all(&with(pe + 24 + 56, &0x1000u32.to_le_bytes())));
}

#[test]
fn survives_truncated_files() {
    let good = system_file("version.dll");
    (0..good.len()).step_by(509).for_each(|n| {
        run_all(&good[..n]);
    });
}

/// Overwrites random values, mostly in headers and data, where the tables are. The seed is fixed.
fn corrupt(name: &str, rounds: usize) {
    let good = system_file(name);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 16) as usize % below
    };
    for _ in 0..rounds {
        let mut d = good.clone();
        for _ in 0..1 + random(60) {
            let at = if random(4) == 0 { random(0x400) } else { random(d.len() - 4) } & !3;
            let near = rd32(&good, random(good.len() - 4) & !3).unwrap();
            let v =
                [0, 1, u32::MAX, i32::MAX as u32, 0x1000, near, near.wrapping_add(4), random(1 << 32) as u32];
            d[at..at + 4].copy_from_slice(&v[random(v.len())].to_le_bytes());
        }
        run_all(&d);
    }
}

#[test]
fn survives_corrupt_headers_and_tables() {
    corrupt("version.dll", 300);
}

#[test]
fn survives_corrupt_cpp_exception_data() {
    corrupt("msvcp_win.dll", 5);
}
