//! Minimal read-only ZIP reader: central directory, stored and deflate entries.

use std::io::Read;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub flags: u16,
    pub method: u16,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub local_header_offset: u32,
    pub is_dir: bool,
}

pub struct Archive {
    data: Vec<u8>,
    pub entries: Vec<Entry>,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl Archive {
    pub fn open(data: Vec<u8>) -> Result<Self, String> {
        let len = data.len();
        if len < 22 {
            return Err("file too small to be a zip archive".into());
        }
        let scan_start = len.saturating_sub(65557);
        let mut eocd = None;
        let mut pos = len - 22;
        loop {
            if u32_at(&data, pos) == Some(0x06054b50) {
                eocd = Some(pos);
                break;
            }
            if pos == scan_start {
                break;
            }
            pos -= 1;
        }
        let eocd = eocd.ok_or_else(|| "zip end-of-central-directory not found".to_string())?;
        let total_entries = u16_at(&data, eocd + 10).unwrap_or(0) as usize;
        let cd_size = u32_at(&data, eocd + 12).unwrap_or(0) as usize;
        let cd_offset = u32_at(&data, eocd + 16).unwrap_or(0) as usize;
        if cd_offset.saturating_add(cd_size) > len {
            return Err("zip central directory extends past end of file".into());
        }
        let mut entries = Vec::with_capacity(total_entries);
        let mut cur = cd_offset;
        for _ in 0..total_entries {
            if u32_at(&data, cur) != Some(0x02014b50) {
                return Err("bad central directory header signature".into());
            }
            let flags = u16_at(&data, cur + 8).unwrap_or(0);
            let method = u16_at(&data, cur + 10).unwrap_or(0);
            let compressed_size = u32_at(&data, cur + 20).unwrap_or(0);
            let uncompressed_size = u32_at(&data, cur + 24).unwrap_or(0);
            let name_len = u16_at(&data, cur + 28).unwrap_or(0) as usize;
            let extra_len = u16_at(&data, cur + 30).unwrap_or(0) as usize;
            let comment_len = u16_at(&data, cur + 32).unwrap_or(0) as usize;
            let local_header_offset = u32_at(&data, cur + 42).unwrap_or(0);
            let name_bytes = data
                .get(cur + 46..cur + 46 + name_len)
                .ok_or_else(|| "truncated zip entry name".to_string())?;
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            let is_dir = name.ends_with('/');
            entries.push(Entry {
                name,
                flags,
                method,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                is_dir,
            });
            cur += 46 + name_len + extra_len + comment_len;
        }
        Ok(Self { data, entries })
    }

    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>, String> {
        if entry.flags & 0x1 != 0 {
            return Err("entry is encrypted".into());
        }
        let off = entry.local_header_offset as usize;
        if u32_at(&self.data, off) != Some(0x04034b50) {
            return Err("bad local file header signature".into());
        }
        let name_len = u16_at(&self.data, off + 26).unwrap_or(0) as usize;
        let extra_len = u16_at(&self.data, off + 28).unwrap_or(0) as usize;
        let start = off + 30 + name_len + extra_len;
        let end = start
            .checked_add(entry.compressed_size as usize)
            .ok_or_else(|| "compressed size overflow".to_string())?;
        let raw = self
            .data
            .get(start..end)
            .ok_or_else(|| "entry data extends past end of file".to_string())?;
        match entry.method {
            0 => Ok(raw.to_vec()),
            8 => {
                let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
                let mut dec = flate2::read::DeflateDecoder::new(raw);
                dec.read_to_end(&mut out)
                    .map_err(|e| format!("inflate failed: {e}"))?;
                Ok(out)
            }
            other => Err(format!("unsupported zip compression method {other}")),
        }
    }
}
