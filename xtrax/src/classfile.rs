//! Java class file reader: constant pool, members, attributes needed for fingerprinting.

const MAGIC: u32 = 0xCAFE_BABE;
const MAX_STRINGS_PER_CLASS: usize = 300;
const MAX_UTF8_PER_CLASS: usize = 400;
pub const ACC_NATIVE: u16 = 0x0100;
pub const ACC_SYNTHETIC: u16 = 0x1000;

#[derive(Clone)]
enum Cp {
    Utf8(String),
    Class(u16),
    Str(u16),
    Slot,
    Other,
}

pub struct ClassInfo {
    pub name: String,
    pub super_name: Option<String>,
    pub access: u16,
    pub major: u16,
    #[allow(dead_code)]
    pub minor: u16,
    pub methods: Vec<(String, String, u16)>,
    pub strings: Vec<String>,
    pub utf8: Vec<String>,
    pub attrs: Vec<String>,
    pub source_file: Option<String>,
}

impl ClassInfo {
    pub fn package(&self) -> String {
        match self.name.rfind('/') {
            Some(i) => self.name[..i].to_string(),
            None => String::new(),
        }
    }

    pub fn simple_name(&self) -> String {
        match self.name.rfind('/') {
            Some(i) => self.name[i + 1..].to_string(),
            None => self.name.clone(),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn need(&self, n: usize) -> Result<(), String> {
        if self.pos + n > self.data.len() {
            Err(format!(
                "truncated at {} (need {}, have {})",
                self.pos,
                n,
                self.data.len().saturating_sub(self.pos)
            ))
        } else {
            Ok(())
        }
    }
    fn u1(&mut self) -> Result<u8, String> {
        self.need(1)?;
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
    fn u2(&mut self) -> Result<u16, String> {
        self.need(2)?;
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }
    fn u4(&mut self) -> Result<u32, String> {
        self.need(4)?;
        let v = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        self.need(n)?;
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn skip(&mut self, n: usize) -> Result<(), String> {
        self.need(n)?;
        self.pos += n;
        Ok(())
    }
}

fn decode_modified_utf8(raw: &[u8]) -> String {
    if raw.windows(2).any(|w| w == [0xC0, 0x80]) {
        let mut fixed = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            if i + 1 < raw.len() && raw[i] == 0xC0 && raw[i + 1] == 0x80 {
                fixed.push(0);
                i += 2;
            } else {
                fixed.push(raw[i]);
                i += 1;
            }
        }
        return String::from_utf8_lossy(&fixed).into_owned();
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn utf8_of(pool: &[Cp], index: usize) -> Result<String, String> {
    match pool.get(index) {
        Some(Cp::Utf8(s)) => Ok(s.clone()),
        _ => Err(format!("constant {index} is not Utf8")),
    }
}

fn class_of(pool: &[Cp], index: usize) -> Result<String, String> {
    match pool.get(index) {
        Some(Cp::Class(name_idx)) => utf8_of(pool, *name_idx as usize),
        _ => Err(format!("constant {index} is not Class")),
    }
}

pub fn parse_class(data: &[u8]) -> Result<ClassInfo, String> {
    let mut r = Reader { data, pos: 0 };
    let magic = r.u4()?;
    if magic != MAGIC {
        return Err(format!("bad magic 0x{magic:08X}"));
    }
    let minor = r.u2()?;
    let major = r.u2()?;
    let cp_count = r.u2()? as usize;
    let mut pool: Vec<Cp> = Vec::with_capacity(cp_count);
    pool.push(Cp::Other);
    let mut index = 1usize;
    while index < cp_count {
        let tag = r.u1()?;
        match tag {
            1 => {
                let len = r.u2()? as usize;
                let raw = r.take(len)?;
                pool.push(Cp::Utf8(decode_modified_utf8(raw)));
            }
            3 | 4 => {
                r.skip(4)?;
                pool.push(Cp::Other);
            }
            5 | 6 => {
                r.skip(8)?;
                pool.push(Cp::Slot);
                pool.push(Cp::Slot);
                index += 1;
            }
            7 => {
                let name_idx = r.u2()?;
                pool.push(Cp::Class(name_idx));
            }
            8 => {
                let idx = r.u2()?;
                pool.push(Cp::Str(idx));
            }
            9 | 10 | 11 | 12 | 17 | 18 => {
                r.skip(4)?;
                pool.push(Cp::Other);
            }
            15 => {
                r.skip(3)?;
                pool.push(Cp::Other);
            }
            16 | 19 | 20 => {
                r.skip(2)?;
                pool.push(Cp::Other);
            }
            other => {
                return Err(format!(
                    "unknown constant pool tag {other} at index {index}"
                ))
            }
        }
        index += 1;
    }

    let access = r.u2()?;
    let this_name = class_of(&pool, r.u2()? as usize)?;
    let super_index = r.u2()? as usize;
    let super_name = if super_index == 0 {
        None
    } else {
        Some(class_of(&pool, super_index)?)
    };
    let interface_count = r.u2()? as usize;
    for _ in 0..interface_count {
        let _ = r.u2()?;
    }

    fn read_members(r: &mut Reader, pool: &[Cp]) -> Result<Vec<(String, String, u16)>, String> {
        let count = r.u2()? as usize;
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let member_access = r.u2()?;
            let name = utf8_of(pool, r.u2()? as usize)?;
            let desc = utf8_of(pool, r.u2()? as usize)?;
            let attr_count = r.u2()? as usize;
            for _ in 0..attr_count {
                let _ = r.u2()?;
                let len = r.u4()? as usize;
                r.skip(len)?;
            }
            members.push((name, desc, member_access));
        }
        Ok(members)
    }
    let _fields = read_members(&mut r, &pool)?;
    let methods = read_members(&mut r, &pool)?;

    let mut attrs: Vec<String> = Vec::new();
    let mut source_file: Option<String> = None;
    let class_attr_count = r.u2()? as usize;
    for _ in 0..class_attr_count {
        let attr_name = utf8_of(&pool, r.u2()? as usize)?;
        let attr_len = r.u4()? as usize;
        attrs.push(attr_name.clone());
        let start = r.pos;
        if attr_name == "SourceFile" && attr_len >= 2 {
            source_file = Some(utf8_of(&pool, r.u2()? as usize)?);
        }
        r.pos = start + attr_len;
        if r.pos > r.data.len() {
            return Err("attribute length exceeds class size".into());
        }
    }

    let mut strings: Vec<String> = Vec::new();
    let mut utf8: Vec<String> = Vec::new();
    for entry in pool.iter() {
        match entry {
            Cp::Str(idx) => {
                if strings.len() >= MAX_STRINGS_PER_CLASS {
                    break;
                }
                if let Ok(value) = utf8_of(&pool, *idx as usize) {
                    if !value.is_empty() && !strings.iter().any(|s| *s == value) {
                        strings.push(value);
                    }
                }
            }
            Cp::Utf8(value) => {
                if utf8.len() < MAX_UTF8_PER_CLASS
                    && !value.is_empty()
                    && !utf8.iter().any(|s| s == value)
                {
                    utf8.push(value.clone());
                }
            }
            _ => {}
        }
    }

    Ok(ClassInfo {
        name: this_name,
        super_name,
        access,
        major,
        minor,
        methods,
        strings,
        utf8,
        attrs,
        source_file,
    })
}

pub fn parse_manifest(entries: &[(String, Vec<u8>)]) -> Vec<(String, String)> {
    let raw = entries
        .iter()
        .find(|(name, _)| name == "META-INF/MANIFEST.MF")
        .map(|(_, data)| data);
    let Some(raw) = raw else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(raw);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut current: Option<usize> = None;
    for line in text.lines() {
        if line.starts_with(' ') {
            if let Some(idx) = current {
                out[idx].1.push_str(&line[1..]);
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let k = key.trim().to_string();
            if let Some(idx) = out.iter().position(|(existing, _)| *existing == k) {
                out[idx].1 = value.trim().to_string();
                current = Some(idx);
            } else {
                out.push((k, value.trim().to_string()));
                current = Some(out.len() - 1);
            }
        } else {
            current = None;
        }
    }
    out
}
