use std::fs;
use std::io;
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"INIZ";
pub const VERSION: u16 = 1;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Oneshot = 0,
    Daemon = 1,
}

#[derive(Clone, Debug)]
pub struct PlanEntry {
    pub kind: Kind,
    pub name: String,
    pub argv: Vec<String>,
}

pub fn write_plan(path: &Path, entries: &[PlanEntry]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&VERSION.to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    for e in entries {
        let name_b = e.name.as_bytes();
        let argv_joined = e.argv.join("\0");
        let argv_b = argv_joined.as_bytes();
        buf.push(e.kind as u8);
        buf.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(argv_b.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_b);
        buf.extend_from_slice(argv_b);
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, buf)
}

pub fn read_plan(bytes: &[u8]) -> io::Result<Vec<PlanEntry>> {
    if bytes.len() < 8 || &bytes[0..4] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad plan magic"));
    }
    let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
    if ver != VERSION {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad plan version"));
    }
    let count = u16::from_le_bytes([bytes[6], bytes[7]]) as usize;
    let mut pos = 8;
    let mut out = Vec::with_capacity(count);

    for _ in 0..count {
        if pos + 5 > bytes.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated entry"));
        }
        let kind = match bytes[pos] {
            0 => Kind::Oneshot,
            _ => Kind::Daemon,
        };
        let name_len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        let argv_len = u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]) as usize;
        pos += 5;
        if pos + name_len + argv_len > bytes.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated payload"));
        }
        let name = String::from_utf8_lossy(&bytes[pos..pos + name_len]).into_owned();
        pos += name_len;
        let raw_argv = String::from_utf8_lossy(&bytes[pos..pos + argv_len]);
        let argv = raw_argv
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        pos += argv_len;
        out.push(PlanEntry { kind, name, argv });
    }
    Ok(out)
}
