//! Parallel static analysis of an x64 PE file: functions, instructions, references, jump tables, names and strings.
//!
//! All addresses in the output files are relative to the image base (RVAs). README.md describes the files.
use rayon::slice::ParallelSliceMut;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

mod analysis;
mod pe;
mod query;
mod tables;
#[cfg(test)]
mod tests;

use pe::Image;

type Res<T> = Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "usage:
  fastload <pe> <outdir>
  fastload find <pe> <outdir> bytes|value|text <query>
  fastload match <old pe> <old outdir> <new pe> <new outdir>";

fn write(dir: &Path, name: &str, f: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<()>) -> Res<()> {
    let mut w = BufWriter::with_capacity(1 << 20, File::create(dir.join(name))?);
    f(&mut w)?;
    Ok(w.flush()?)
}

fn write_u32s(w: &mut impl Write, values: &[u32]) -> std::io::Result<()> {
    values.iter().try_for_each(|v| w.write_all(&v.to_le_bytes()))
}

fn open(path: &str) -> Res<memmap2::Mmap> {
    let file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    // SAFETY: the mapping is only read. Another program changing the file meanwhile could change the bytes we see.
    Ok(unsafe { memmap2::Mmap::map(&file) }.map_err(|e| format!("{path}: {e}"))?)
}

fn image(data: &[u8]) -> Res<Image<'_>> {
    let mut img = Image::parse(data).ok_or("not an x64 PE file")?;
    tables::fix_dump_sections(&mut img);
    Ok(img)
}

fn analyze(input: &str, out: &str) -> Res<()> {
    let t = Instant::now();
    let map = open(input)?;
    let img = image(&map)?;
    let mut a = analysis::analyze(&img);
    let rtti = tables::rtti(&img, &a.rel);
    let imports = tables::imports(&img);
    let exports = tables::export_names(&img);
    let strings = tables::strings(&img, &a.xrefs, &rtti);

    let dir = Path::new(out);
    std::fs::create_dir_all(dir)?;
    write(dir, "layout.txt", |w| w.write_all(if img.memory { b"memory" } else { b"file" }))?;
    write(dir, "funcs.bin", |w| a.funcs.iter().try_for_each(|r| write_u32s(w, &[r.start, r.end, r.root])))?;
    // Sorted by target, as two columns, so the plugin can binary-search "who refers to this" without loading it.
    a.xrefs.par_sort_unstable_by_key(|x| (x.1, x.0));
    write(dir, "xref_to.bin", |w| a.xrefs.iter().try_for_each(|x| write_u32s(w, &[x.1])))?;
    write(dir, "xref_from.bin", |w| a.xrefs.iter().try_for_each(|x| write_u32s(w, &[x.0])))?;
    write(dir, "heads.bin", |w| {
        a.heads.0.iter().try_for_each(|h| w.write_all(&h.load(Relaxed).to_le_bytes()))
    })?;
    write(dir, "tables.bin", |w| {
        a.tables.iter().try_for_each(|(jump, table, targets)| {
            write_u32s(w, &[*jump, *table, targets.len() as u32])?;
            write_u32s(w, targets)
        })
    })?;
    write(dir, "unresolved.bin", |w| write_u32s(w, &a.unresolved))?;
    write(dir, "strings.bin", |w| strings.iter().try_for_each(|s| write_u32s(w, &[s.0, s.1, s.2 as u32])))?;
    write(dir, "imports.tsv", |w| {
        imports.iter().try_for_each(|(a, module, ordinal, name)| {
            let ordinal = ordinal.map_or(String::new(), |o| o.to_string());
            writeln!(w, "{a:x}\t{module}\t{ordinal}\t{name}")
        })
    })?;
    write(dir, "exports.tsv", |w| exports.iter().try_for_each(|(a, n)| writeln!(w, "{a:x}\t{n}")))?;
    write(dir, "rtti.tsv", |w| rtti.iter().try_for_each(|(a, n)| writeln!(w, "{a:x}\t{n}")))?;

    if img.memory {
        println!("raw memory dump: sections are read at their addresses");
    }
    println!(
        "strings {}, imports {}, exports {}, rtti names {}",
        strings.len(),
        imports.len(),
        exports.len(),
        rtti.len()
    );
    println!(
        "functions {} (ranges {}), instructions {}, xrefs {}, jump tables {}, unresolved indirect jumps {}, undecodable {}, total {:.2}s",
        a.funcs.iter().filter(|r| r.root == r.start).count(),
        a.funcs.len(),
        a.heads.count(),
        a.xrefs.len(),
        a.tables.len(),
        a.unresolved.len(),
        a.bad,
        t.elapsed().as_secs_f64()
    );
    Ok(())
}

fn run() -> Res<()> {
    let args = std::env::args_os().skip(1).map(|a| a.into_string()).collect::<Result<Vec<_>, _>>();
    let args = args.map_err(|a| format!("not valid Unicode: {}", a.display()))?;
    let mut out = BufWriter::new(std::io::stdout().lock());
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["find", pe, dir, kind, query] => {
            let map = open(pe)?;
            for hit in query::find(&image(&map)?, dir, kind, query)? {
                writeln!(out, "{hit:x}")?;
            }
        }
        ["match", old, old_dir, new, new_dir] => {
            let (a, b) = (open(old)?, open(new)?);
            for (x, y, how) in query::matches(&image(&a)?, old_dir, &image(&b)?, new_dir)? {
                writeln!(out, "{x:x}\t{y:x}\t{how}")?;
            }
        }
        [input, dir] => {
            drop(out); // println! needs the lock
            return analyze(input, dir);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(out.flush()?)
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}
