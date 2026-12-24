//! Headers and sections of an x64 PE file. The file is untrusted: every read is checked.
use iced_x86::{Decoder, DecoderOptions};

pub struct Section {
    pub va: u32,
    pub vsize: u32,
    pub raw: u32,
    pub rsize: u32,
    pub exec: bool,
}

pub struct Image<'a> {
    pub data: &'a [u8],
    pub base: u64,
    pub size: u32,
    pub entry: u32,
    pub dirs: Vec<(u32, u32)>,
    pub secs: Vec<Section>,
    /// The file is a copy of the loaded program from memory: every section is at its address, not at its file offset.
    pub memory: bool,
}

pub fn rd<const N: usize>(d: &[u8], o: usize) -> Option<[u8; N]> {
    d.get(o..o.checked_add(N)?)?.try_into().ok()
}
pub fn rd16(d: &[u8], o: usize) -> Option<u16> {
    rd(d, o).map(u16::from_le_bytes)
}
pub fn rd32(d: &[u8], o: usize) -> Option<u32> {
    rd(d, o).map(u32::from_le_bytes)
}

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.get(..2)? != b"MZ" {
            return None;
        }
        let pe = rd32(data, 60)? as usize;
        if data.get(pe..pe + 4)? != b"PE\0\0" || rd16(data, pe + 4)? != 0x8664 {
            return None;
        }
        let opt = pe + 24;
        let (base, size) = (rd(data, opt + 24).map(u64::from_le_bytes)?, rd32(data, opt + 56)?);
        // Windows does not load images above 2 GB. With this, address arithmetic below cannot overflow.
        if size > i32::MAX as u32 || base.checked_add(size as u64).is_none() {
            return None;
        }
        let (n, opt_size) = (rd16(data, pe + 6)? as usize, rd16(data, pe + 20)? as usize);
        let ndirs = (rd32(data, opt + 108)? as usize).min(16);
        let dirs = (0..ndirs)
            .map(|i| Some((rd32(data, opt + 112 + 8 * i)?, rd32(data, opt + 116 + 8 * i)?)))
            .collect::<Option<_>>()?;
        let secs = (0..n)
            .map(|i| {
                let s = opt + opt_size + 40 * i;
                let va = rd32(data, s + 12)?;
                let room = size.saturating_sub(va); // nothing of a section counts beyond the end of the image
                Some(Section {
                    va,
                    vsize: rd32(data, s + 8)?.min(room),
                    rsize: rd32(data, s + 16)?.min(room),
                    raw: rd32(data, s + 20)?,
                    exec: rd32(data, s + 36)? & 0x2000_0000 != 0,
                })
            })
            .collect::<Option<_>>()?;
        let mut img = Image { data, base, size, entry: rd32(data, opt + 16)?, dirs, secs, memory: false };
        let (table, len) = img.dir(3);
        img.memory = !img.exception_table(img.at(table), len)
            && img.exception_table(data.get(table as usize..).unwrap_or(&[]), len);
        if img.memory {
            for s in &mut img.secs {
                (s.raw, s.rsize) = (s.va, s.vsize.max(s.rsize));
            }
        }
        Some(img)
    }
    /// Whether `d` starts like the exception table, which is sorted by address. Nearly every x64 program has one.
    fn exception_table(&self, d: &[u8], len: u32) -> bool {
        let count = (len as usize / 12).min(16);
        let mut last = 0;
        count > 0
            && d.len() >= 12 * count
            && d.as_chunks::<12>().0.iter().take(count).all(|e| {
                let (start, end) = (rd32(e, 0).unwrap_or(0), rd32(e, 4).unwrap_or(0));
                let ok = last <= start && 0 < start && start < end && end <= self.size;
                last = end;
                ok
            })
    }
    pub fn section(&self, rva: u32) -> Option<&Section> {
        self.secs.iter().find(|s| rva >= s.va && rva - s.va < s.vsize.max(s.rsize))
    }
    /// File bytes from `rva` to the end of its section.
    pub fn at(&self, rva: u32) -> &'a [u8] {
        self.section(rva)
            .and_then(|s| {
                let (o, end) = (
                    s.raw as usize + (rva - s.va) as usize,
                    (s.raw as usize + s.rsize as usize).min(self.data.len()),
                );
                self.data.get(o..end)
            })
            .unwrap_or(&[])
    }
    pub fn decoder(&self, rva: u32) -> Decoder<'a> {
        Decoder::with_ip(64, self.at(rva), self.base.wrapping_add(rva as u64), DecoderOptions::NONE)
    }
    pub fn exec(&self, rva: u32) -> bool {
        self.section(rva).is_some_and(|s| s.exec)
    }
    pub fn rva(&self, va: u64) -> Option<u32> {
        va.checked_sub(self.base).filter(|r| *r < self.size as u64).map(|r| r as u32)
    }
    pub fn dir(&self, i: usize) -> (u32, u32) {
        self.dirs.get(i).copied().unwrap_or((0, 0))
    }
}
