use crate::error::{ErrorCode, Result, SandboxError};
use std::io::{self, Read};

pub const STANDARD_SYSTEM_BIN_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

pub const STANDARD_SYSTEM_BIN_REL_DIRS: &[&str] = &[
    "usr/local/bin",
    "usr/local/sbin",
    "usr/bin",
    "bin",
    "usr/sbin",
    "sbin",
];

const FORBIDDEN_SYSTEM_PREFIXES: &[&str] = &[
    "/workspace",
    "/tmp",
    "/var/tmp",
    "/data",
    "/dev",
    "/proc",
    "/sys",
    "/run",
];

/// Returns `true` if `abs_path` is `/` or resides inside a writable/pseudo-fs sandbox directory
/// (`/workspace`, `/tmp`, `/var/tmp`, `/data`, `/dev`, `/proc`, `/sys`, `/run`).
pub fn is_forbidden_system_path(abs_path: &str) -> bool {
    let norm = if abs_path == "/" {
        "/"
    } else {
        abs_path.trim_end_matches('/')
    };
    norm == "/"
        || FORBIDDEN_SYSTEM_PREFIXES.iter().any(|p| {
            norm == *p
                || norm
                    .strip_prefix(p)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Zero-allocation-per-byte RFC 3986 percent encoder (`encode_slash == true` encodes `/`).
pub fn percent_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Percent-decodes `%XX` sequences into UTF-8 bytes, returning `None` on malformed escapes or invalid UTF-8.
pub fn percent_decode_strict(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Lenient percent-decoder (preserves invalid `%` literals verbatim; suitable for OTLP header env values).
pub fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reads at most `max_bytes` from `reader`, returning `ErrorCode::InvalidArgument` if the stream
/// produces more than `max_bytes` bytes.
pub fn read_bounded_bytes<R: Read>(
    reader: R,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SandboxError::invalid_arg(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

/// Maximum allowed decompressed trailer bytes after tar EOF (1 MiB, >100x GNU tar's 10 KiB
/// default record padding) to block trailing decompression bombs without breaking real archives.
pub const MAX_TAR_TRAILER_BYTES: u64 = 1024 * 1024;

/// Drains remaining bytes from `reader` (e.g. gzip/zstd trailer after tar EOF) strictly bounded
/// to `max_bytes`, failing closed on decompression bombs that append gigabytes after tar EOF.
pub fn drain_bounded<R: Read>(mut reader: R, max_bytes: u64, label: &str) -> Result<u64> {
    let drained = io::copy(
        &mut (&mut reader).take(max_bytes.saturating_add(1)),
        &mut io::sink(),
    )?;
    if drained > max_bytes {
        return Err(SandboxError::new(
            ErrorCode::InvalidArgument,
            format!("{label} trailing stream exceeds maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(drained)
}
