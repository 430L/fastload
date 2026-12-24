//! Runs the built program on files that come with Windows.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fastload(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fastload")).args(args).output().unwrap()
}

fn lines(o: &Output) -> Vec<String> {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).lines().map(String::from).collect()
}

/// A new folder for one test.
fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn system_file(name: &str) -> String {
    format!("{}\\System32\\{name}", std::env::var("SystemRoot").unwrap())
}

#[test]
fn analyzes_searches_and_matches() {
    let (dir, dll) = (folder("analyze"), system_file("version.dll"));
    let out = dir.to_str().unwrap();
    assert!(lines(&fastload(&[&dll, out]))[1].starts_with("functions "));
    let size = |f: &str| std::fs::metadata(dir.join(f)).unwrap().len();
    assert!(size("funcs.bin") > 0 && size("funcs.bin").is_multiple_of(12));
    assert_eq!(size("xref_to.bin"), size("xref_from.bin"));
    let exports = std::fs::read_to_string(dir.join("exports.tsv")).unwrap();
    assert!(exports.lines().any(|l| l.ends_with("\tGetFileVersionInfoW")));

    let calls = lines(&fastload(&["find", &dll, out, "text", "call"]));
    assert!(!calls.is_empty());
    assert!(!lines(&fastload(&["find", &dll, out, "bytes", "48 8b ??"])).is_empty());
    assert!(!lines(&fastload(&["find", &dll, out, "value", "0x20"])).is_empty());

    // A file matched with itself pairs every function with itself.
    let pairs = lines(&fastload(&["match", &dll, out, &dll, out]));
    assert!(!pairs.is_empty());
    assert!(pairs.iter().map(|l| l.split('\t').collect::<Vec<_>>()).all(|p| p[0] == p[1]));
}

#[test]
fn bad_input_is_an_error_not_a_crash() {
    let (dir, dll) = (folder("bad"), system_file("version.dll"));
    let path = |n: &str| dir.join(n).to_str().unwrap().to_string();
    std::fs::write(path("empty"), "").unwrap();
    std::fs::write(path("text"), "not a program").unwrap();
    std::fs::write(path("cut"), &std::fs::read(&dll).unwrap()[..200]).unwrap();
    // Results of some other file: the numbers in them do not fit.
    std::fs::create_dir(path("junk")).unwrap();
    for f in ["funcs.bin", "heads.bin", "strings.bin"] {
        std::fs::write(dir.join("junk").join(f), [0xff; 120]).unwrap();
    }
    let [missing, empty, text, cut, junk, out] = ["missing", "empty", "text", "cut", "junk", "out"].map(path);
    let bad: [&[&str]; 9] = [
        &[],
        &[&missing, &out],
        &[&empty, &out],
        &[&text, &out],
        &[&cut, &out],
        &["find", &dll, &out, "text", "call"],
        &["find", &dll, &junk, "bytes", "zz"],
        &["find", &dll, &junk, "value", "zz"],
        &["find", &dll, &junk, "colour", "red"],
    ];
    for args in bad {
        let o = fastload(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(!o.stderr.is_empty());
    }
    lines(&fastload(&["match", &dll, &junk, &dll, &junk]));
}

/// A raw memory dump has every section at its address. It gives the same results as the file it was loaded from.
#[test]
fn reads_raw_memory_dumps() {
    let (dir, dll) = (folder("dump"), system_file("version.dll"));
    let file = std::fs::read(&dll).unwrap();
    let u32_at = |o: usize| u32::from_le_bytes(file[o..o + 4].try_into().unwrap()) as usize;
    let pe = u32_at(60);
    let sections = pe + 24 + (u32_at(pe + 20) & 0xffff);
    let mut dump = vec![0; u32_at(pe + 80)];
    let headers = u32_at(pe + 84);
    dump[..headers].copy_from_slice(&file[..headers]);
    for s in (0..u32_at(pe + 4) >> 16).map(|i| sections + 40 * i) {
        let (va, len, raw) = (u32_at(s + 12), u32_at(s + 16), u32_at(s + 20));
        dump[va..va + len].copy_from_slice(&file[raw..raw + len]);
        dump[s + 20..s + 24].fill(0); // in some DLLs the file offsets are the addresses: make sure they differ
    }
    let [path, a, b] = ["dump.bin", "a", "b"].map(|n| dir.join(n).to_str().unwrap().to_string());
    std::fs::write(&path, dump).unwrap();
    lines(&fastload(&[&dll, &a]));
    assert!(lines(&fastload(&[&path, &b]))[0].starts_with("raw memory dump"));
    for f in std::fs::read_dir(&a).unwrap().map(|f| f.unwrap().file_name()).filter(|f| f != "layout.txt") {
        assert!(
            std::fs::read(dir.join("a").join(&f)).unwrap() == std::fs::read(dir.join("b").join(&f)).unwrap(),
            "{f:?}"
        );
    }
}
