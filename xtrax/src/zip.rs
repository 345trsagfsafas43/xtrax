//! Minimal read-only ZIP reader: central directory, stored and deflate entries.
//! ZIP64 (EOCD64 + extra-field sizes/offsets), CRC-32 verification, and
//! bounded decompression with per-entry and total caps (audit XT-12).

use std::io::Read;

/// Largest single entry decompressed into memory (64 MiB, mirrors Python).
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Largest total archive decompression across one scan (1 GiB).
pub const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub flags: u16,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub crc32: u32,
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

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    d.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// CRC-32 (IEEE, reflected) — the ZIP integrity check.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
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
        // ZIP64: saturated EOCD fields defer to the EOCD64 record located
        // immediately before the classic EOCD (or via the locator).
        let mut total_entries = u16_at(&data, eocd + 10).unwrap_or(0) as u64;
        let mut cd_size = u32_at(&data, eocd + 12).unwrap_or(0) as u64;
        let mut cd_offset = u32_at(&data, eocd + 16).unwrap_or(0) as u64;
        if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            // EOCD64 locator (20 bytes) sits right before the classic EOCD;
            // EOCD64 record precedes the locator.
            let loc = eocd.saturating_sub(20);
            if u32_at(&data, loc) == Some(0x07064b50) {
                if let Some(rec) = u64_at(&data, loc + 8).map(|v| v as usize) {
                    if u32_at(&data, rec) == Some(0x06064b50) {
                        total_entries = u64_at(&data, rec + 32).unwrap_or(total_entries);
                        cd_size = u64_at(&data, rec + 40).unwrap_or(cd_size);
                        cd_offset = u64_at(&data, rec + 48).unwrap_or(cd_offset);
                    }
                }
            }
            if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
                return Err("zip64 end-of-central-directory not locatable".into());
            }
        }
        let total_entries = total_entries as usize;
        let cd_size = cd_size as usize;
        let cd_offset = cd_offset as usize;
        if cd_offset.saturating_add(cd_size) > len {
            return Err("zip central directory extends past end of file".into());
        }
        let mut entries = Vec::with_capacity(total_entries.min(1 << 20));
        let mut cur = cd_offset;
        for _ in 0..total_entries {
            if u32_at(&data, cur) != Some(0x02014b50) {
                return Err("bad central directory header signature".into());
            }
            let flags = u16_at(&data, cur + 8).unwrap_or(0);
            let method = u16_at(&data, cur + 10).unwrap_or(0);
            let crc32_val = u32_at(&data, cur + 16).unwrap_or(0);
            let mut compressed_size = u32_at(&data, cur + 20).unwrap_or(0xFFFF_FFFF) as u64;
            let mut uncompressed_size = u32_at(&data, cur + 24).unwrap_or(0xFFFF_FFFF) as u64;
            let name_len = u16_at(&data, cur + 28).unwrap_or(0) as usize;
            let extra_len = u16_at(&data, cur + 30).unwrap_or(0) as usize;
            let comment_len = u16_at(&data, cur + 32).unwrap_or(0) as usize;
            let mut local_header_offset = u32_at(&data, cur + 42).unwrap_or(0xFFFF_FFFF) as u64;
            // ZIP64 extra field (id 0x0001): values in order uncompressed,
            // compressed, local offset, disk — present only when saturated.
            let extra_start = cur + 46 + name_len;
            let extra_end = extra_start + extra_len;
            let mut p = extra_start;
            while p + 4 <= extra_end {
                let tag = u16_at(&data, p).unwrap_or(0);
                let sz = u16_at(&data, p + 2).unwrap_or(0) as usize;
                let body = p + 4;
                if tag == 0x0001 {
                    let mut q = body;
                    if uncompressed_size == 0xFFFF_FFFF {
                        if let Some(v) = u64_at(&data, q) {
                            uncompressed_size = v;
                        }
                        q += 8;
                    }
                    if compressed_size == 0xFFFF_FFFF {
                        if let Some(v) = u64_at(&data, q) {
                            compressed_size = v;
                        }
                        q += 8;
                    }
                    if local_header_offset == 0xFFFF_FFFF {
                        if let Some(v) = u64_at(&data, q) {
                            local_header_offset = v;
                        }
                        q += 8;
                    }
                    let _ = q;
                }
                p = body + sz;
            }
            if compressed_size == 0xFFFF_FFFF
                || uncompressed_size == 0xFFFF_FFFF
                || local_header_offset == 0xFFFF_FFFF
            {
                return Err("zip64 entry size/offset not resolvable".into());
            }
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
                crc32: crc32_val,
                is_dir,
            });
            cur += 46 + name_len + extra_len + comment_len;
        }
        Ok(Self { data, entries })
    }

    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>, String> {
        self.read_bounded(entry, MAX_ENTRY_BYTES)
    }

    /// Bounded read: declared size is checked before allocation, inflate is
    /// capped with `take`, and the result is CRC-verified (audit XT-12).
    pub fn read_bounded(&self, entry: &Entry, cap: u64) -> Result<Vec<u8>, String> {
        if entry.flags & 0x1 != 0 {
            return Err("entry is encrypted".into());
        }
        if entry.uncompressed_size > cap {
            return Err(format!(
                "entry {} uncompressed size {} exceeds cap {}",
                entry.name, entry.uncompressed_size, cap
            ));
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
        let out = match entry.method {
            0 => {
                if (raw.len() as u64) != entry.uncompressed_size {
                    return Err(format!(
                        "entry {} stored size mismatch: {} != {}",
                        entry.name,
                        raw.len(),
                        entry.uncompressed_size
                    ));
                }
                raw.to_vec()
            }
            8 => {
                let hint = entry.uncompressed_size.min(cap) as usize;
                let mut out = Vec::with_capacity(hint);
                let mut dec = flate2::read::DeflateDecoder::new(raw).take(cap.saturating_add(1));
                dec.read_to_end(&mut out)
                    .map_err(|e| format!("inflate failed: {e}"))?;
                if out.len() as u64 > cap {
                    return Err(format!(
                        "entry {} decompressed past cap {}",
                        entry.name, cap
                    ));
                }
                out
            }
            other => return Err(format!("unsupported zip compression method {other}")),
        };
        if out.len() as u64 != entry.uncompressed_size {
            return Err(format!(
                "entry {} size mismatch: got {} declared {}",
                entry.name,
                out.len(),
                entry.uncompressed_size
            ));
        }
        if crc32(&out) != entry.crc32 {
            return Err(format!("entry {} CRC mismatch", entry.name));
        }
        Ok(out)
    }
}
