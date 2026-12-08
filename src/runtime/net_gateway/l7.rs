use std::io::{ErrorKind, Read};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedL7 { AnyTcp, HttpOnly, HttpsOnly, HttpOrHttps }

/// Request body framing mode enforced after initial HTTP/1.x header inspection to block pipelining/smuggling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpRequestBodyGate {
    Fixed { remaining: u64 },
    Chunked(ChunkedBodyParser),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedBodyParser { state: ChunkedState, line_buf: Vec<u8> }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkedState {
    SizeLine,
    Data { remaining: u64 },
    DataCr,
    DataLf,
    TrailerLineStart,
    TrailerLineBody,
    TrailerLineCr,
    FinalLf,
    Done,
}

impl HttpRequestBodyGate {
    pub fn fixed(content_length: u64) -> Self { Self::Fixed { remaining: content_length } }
    pub fn chunked() -> Self { Self::Chunked(ChunkedBodyParser { state: ChunkedState::SizeLine, line_buf: Vec::new() }) }

    pub fn is_finished(&self) -> bool {
        match self {
            Self::Fixed { remaining } => *remaining == 0,
            Self::Chunked(p) => matches!(p.state, ChunkedState::Done),
        }
    }

    pub fn consume(&mut self, bytes: &[u8]) -> std::result::Result<bool, &'static str> {
        match self {
            Self::Fixed { remaining } => {
                if (bytes.len() as u64) > *remaining { return Err("L7_HTTP_PIPELINING_BLOCKED"); }
                *remaining -= bytes.len() as u64;
                Ok(*remaining == 0)
            }
            Self::Chunked(parser) => parser.consume(bytes),
        }
    }
}

impl ChunkedBodyParser {
    fn consume(&mut self, bytes: &[u8]) -> std::result::Result<bool, &'static str> {
        const MAX_CHUNK_LINE: usize = 128;
        const MAX_TRAILER_LINE: usize = 4096;
        const FORBIDDEN_TRAILERS: &[&str] = &[
            "host", "content-length", "transfer-encoding", "connection", "upgrade", "keep-alive", "proxy-connection",
        ];
        let mut i = 0usize;
        while i < bytes.len() {
            match self.state {
                ChunkedState::Done => return Err("L7_HTTP_PIPELINING_BLOCKED"),
                ChunkedState::SizeLine => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\n' {
                        let line = self.line_buf.strip_suffix(b"\r").ok_or("L7_INVALID_HTTP")?;
                        if line.iter().any(|&c| c == b'\r' || (c.is_ascii_control() && c != b'\t')) {
                            return Err("L7_INVALID_HTTP");
                        }
                        let sz = line.split(|&c| c == b';').next().unwrap_or(b"");
                        if sz.is_empty() || sz.len() > 16 || !sz.iter().all(u8::is_ascii_hexdigit) {
                            return Err("L7_INVALID_HTTP");
                        }
                        let size = u64::from_str_radix(std::str::from_utf8(sz).map_err(|_| "L7_INVALID_HTTP")?, 16)
                            .map_err(|_| "L7_INVALID_HTTP")?;
                        self.line_buf.clear();
                        self.state = if size == 0 { ChunkedState::TrailerLineStart } else { ChunkedState::Data { remaining: size } };
                    } else {
                        if self.line_buf.len() >= MAX_CHUNK_LINE { return Err("L7_INVALID_HTTP"); }
                        self.line_buf.push(b);
                    }
                }
                ChunkedState::Data { ref mut remaining } => {
                    let take = ((bytes.len() - i) as u64).min(*remaining);
                    i += take as usize;
                    *remaining -= take;
                    if *remaining == 0 { self.state = ChunkedState::DataCr; }
                }
                ChunkedState::DataCr | ChunkedState::DataLf | ChunkedState::TrailerLineCr | ChunkedState::FinalLf => {
                    let (expected, next) = match self.state {
                        ChunkedState::DataCr => (b'\r', ChunkedState::DataLf),
                        ChunkedState::DataLf => (b'\n', ChunkedState::SizeLine),
                        ChunkedState::TrailerLineCr => (b'\n', ChunkedState::TrailerLineStart),
                        ChunkedState::FinalLf => (b'\n', ChunkedState::Done),
                        _ => unreachable!(),
                    };
                    if bytes[i] != expected { return Err("L7_INVALID_HTTP"); }
                    i += 1;
                    self.state = next;
                }
                ChunkedState::TrailerLineStart => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\r' { self.state = ChunkedState::FinalLf; }
                    else if b == b'\n' || b.is_ascii_control() { return Err("L7_INVALID_HTTP"); }
                    else { self.line_buf.clear(); self.line_buf.push(b); self.state = ChunkedState::TrailerLineBody; }
                }
                ChunkedState::TrailerLineBody => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\r' {
                        let line = std::str::from_utf8(&self.line_buf).map_err(|_| "L7_INVALID_HTTP")?;
                        let (name, _) = line.split_once(':').ok_or("L7_INVALID_HTTP")?;
                        if name.is_empty()
                            || name.bytes().any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
                            || FORBIDDEN_TRAILERS.iter().any(|f| name.eq_ignore_ascii_case(f))
                        {
                            return Err("L7_INVALID_HTTP");
                        }
                        self.line_buf.clear();
                        self.state = ChunkedState::TrailerLineCr;
                    } else if b == b'\n' || (b.is_ascii_control() && b != b'\t') {
                        return Err("L7_INVALID_HTTP");
                    } else {
                        if self.line_buf.len() >= MAX_TRAILER_LINE { return Err("L7_INVALID_HTTP"); }
                        self.line_buf.push(b);
                    }
                }
            }
        }
        Ok(matches!(self.state, ChunkedState::Done))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7InspectResult {
    AllowedHttp { host: String, rewritten_initial: Vec<u8>, body_gate: HttpRequestBodyGate },
    AllowedHttps { sni: String, initial_bytes: Vec<u8> },
    Blocked { reason: &'static str },
}

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_TLS_HELLO_BYTES: usize = 32 * 1024;
const MAX_TLS_WIRE_BYTES: usize = MAX_TLS_HELLO_BYTES + 2048;
const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE"];

#[inline] fn blocked(reason: &'static str) -> L7InspectResult { L7InspectResult::Blocked { reason } }
#[inline] fn norm_host(h: &str) -> String { h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase() }

pub fn inspect_stream_l7<R: Read>(
    reader: &mut R,
    allowed_l7: AllowedL7,
    expected_host: &str,
    expected_port: u16,
) -> L7InspectResult {
    let norm_expected = norm_host(expected_host);
    let (mut buf, mut chunk) = (Vec::with_capacity(2048), [0u8; 4096]);
    while buf.len() < 3 {
        match read_chunk_retry(reader, &mut chunk) {
            Ok(0) => return blocked("L7_EMPTY_CLIENT_STREAM"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return blocked("L7_CLIENT_READ_TIMEOUT"),
        }
    }
    if buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        return if matches!(allowed_l7, AllowedL7::HttpsOnly | AllowedL7::HttpOrHttps) {
            inspect_tls_client_hello(reader, buf, &norm_expected)
        } else { blocked("L7_HTTPS_NOT_ALLOWED") };
    }
    if buf[0].is_ascii_uppercase() {
        return if matches!(allowed_l7, AllowedL7::HttpOnly | AllowedL7::HttpOrHttps) {
            inspect_plain_http(reader, buf, &norm_expected, expected_port)
        } else {
            blocked(if starts_like_http_method(&buf) { "L7_HTTP_NOT_ALLOWED" } else { "L7_NON_HTTP_HTTPS_BLOCKED" })
        };
    }
    blocked("L7_NON_HTTP_HTTPS_BLOCKED")
}

fn read_chunk_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn starts_like_http_method(buf: &[u8]) -> bool {
    let ascii_len = buf.iter().take(10).take_while(|b| b.is_ascii_uppercase()).count();
    if ascii_len == 0 { return false; }
    let prefix = std::str::from_utf8(&buf[..ascii_len]).unwrap_or("");
    if ascii_len == buf.len() {
        ALLOWED_HTTP_METHODS.iter().any(|m| m.starts_with(prefix))
    } else {
        buf[ascii_len] == b' ' && ALLOWED_HTTP_METHODS.contains(&prefix)
    }
}

fn inspect_tls_client_hello<R: Read>(reader: &mut R, mut buf: Vec<u8>, expected_host: &str) -> L7InspectResult {
    let (mut chunk, mut assembler) = ([0u8; 4096], TlsHelloAssembler::default());
    loop {
        if buf.len() >= 5 {
            match assembler.advance(&buf) {
                TlsFraming::Complete(hello_body) => {
                    return match parse_sni_from_client_hello(&hello_body) {
                        Ok(Some(sni)) => {
                            let norm_sni = norm_host(&sni);
                            if !norm_sni.ends_with('.') && norm_sni == expected_host {
                                L7InspectResult::AllowedHttps { sni: norm_sni, initial_bytes: buf }
                            } else { blocked("L7_TLS_SNI_MISMATCH") }
                        }
                        Ok(None) => blocked("L7_TLS_SNI_MISSING"),
                        Err(reason) => blocked(reason),
                    };
                }
                TlsFraming::NeedMore => {}
                TlsFraming::Invalid(reason) => return blocked(reason),
            }
        }
        if buf.len() >= MAX_TLS_WIRE_BYTES { return blocked("L7_TLS_INVALID_CLIENT_HELLO"); }
        let max_read = (MAX_TLS_WIRE_BYTES - buf.len()).min(chunk.len());
        match read_chunk_retry(reader, &mut chunk[..max_read]) {
            Ok(0) => return blocked("L7_TLS_INVALID_CLIENT_HELLO"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return blocked("L7_CLIENT_READ_TIMEOUT"),
        }
    }
}

enum TlsFraming { Complete(Vec<u8>), NeedMore, Invalid(&'static str) }

#[derive(Default)]
struct TlsHelloAssembler { offset: usize, handshake_stream: Vec<u8>, expected_hello_total: Option<usize> }

impl TlsHelloAssembler {
    fn advance(&mut self, buf: &[u8]) -> TlsFraming {
        while self.offset < buf.len() {
            if buf.len() - self.offset < 5 { return TlsFraming::NeedMore; }
            let h = &buf[self.offset..self.offset + 5];
            let rec_len = u16::from_be_bytes([h[3], h[4]]) as usize;
            if h[0] != 0x16 || h[1] != 0x03 || h[2] > 0x04 || rec_len == 0 || rec_len > 16384 {
                return TlsFraming::Invalid("L7_TLS_INVALID_CLIENT_HELLO");
            }
            if buf.len() - self.offset < 5 + rec_len { return TlsFraming::NeedMore; }
            self.handshake_stream.extend_from_slice(&buf[self.offset + 5..self.offset + 5 + rec_len]);
            self.offset += 5 + rec_len;
            if self.expected_hello_total.is_none() && self.handshake_stream.len() >= 4 {
                let hs = &self.handshake_stream;
                let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
                if hs[0] != 0x01 || !(38..=MAX_TLS_HELLO_BYTES).contains(&hs_len) {
                    return TlsFraming::Invalid("L7_TLS_INVALID_CLIENT_HELLO");
                }
                self.expected_hello_total = Some(4 + hs_len);
            }
            if let Some(total) = self.expected_hello_total && self.handshake_stream.len() >= total {
                return TlsFraming::Complete(self.handshake_stream[4..total].to_vec());
            }
        }
        TlsFraming::NeedMore
    }
}

struct ByteCursor<'a>(&'a [u8]);
impl<'a> ByteCursor<'a> {
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], &'static str> {
        if self.0.len() < n { return Err("L7_TLS_INVALID_CLIENT_HELLO"); }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> std::result::Result<u8, &'static str> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> std::result::Result<u16, &'static str> { let b = self.take(2)?; Ok(u16::from_be_bytes([b[0], b[1]])) }
}

/// Parses RFC 5246 / RFC 8446 `ClientHello` body and extracts `server_name` (SNI, type 0x0000).
pub fn parse_sni_from_client_hello(body: &[u8]) -> std::result::Result<Option<String>, &'static str> {
    const ERR: &str = "L7_TLS_INVALID_CLIENT_HELLO";
    let mut cur = ByteCursor(body);
    let hdr = cur.take(34)?; // legacy_version (2B) + random (32B)
    if hdr[0] != 0x03 || hdr[1] > 0x04 { return Err(ERR); }
    let sid_len = cur.u8()? as usize;
    cur.take(sid_len)?;
    let cs_len = cur.u16()? as usize;
    if cs_len == 0 || !cs_len.is_multiple_of(2) { return Err(ERR); }
    cur.take(cs_len)?;
    let comp_len = cur.u8()? as usize;
    if comp_len == 0 { return Err(ERR); }
    cur.take(comp_len)?;
    if cur.0.is_empty() { return Ok(None); }
    let ext_total = cur.u16()? as usize;
    if ext_total != cur.0.len() { return Err(ERR); }
    let mut exts = ByteCursor(cur.take(ext_total)?);
    let (mut found_sni, mut seen_sni_ext) = (None, false);
    while !exts.0.is_empty() {
        let (ext_type, ext_len) = (exts.u16()?, exts.u16()? as usize);
        let ext_data = exts.take(ext_len)?;
        // Block TLS 1.3 ECH (0xfe0d), draft ECH (0xfe0c), and ESNI (0xffce).
        if matches!(ext_type, 0xfe0d | 0xfe0c | 0xffce) { return Err("L7_TLS_ECH_NOT_ALLOWED"); }
        if ext_type == 0x0000 {
            if seen_sni_ext { return Err(ERR); }
            seen_sni_ext = true;
            let mut list = ByteCursor(ext_data);
            let list_len = list.u16()? as usize;
            if list_len == 0 || list_len != list.0.len() { return Err(ERR); }
            while !list.0.is_empty() {
                let (name_type, name_len) = (list.u8()?, list.u16()? as usize);
                if name_len == 0 { return Err(ERR); }
                let name_bytes = list.take(name_len)?;
                if name_type == 0x00 {
                    let s = std::str::from_utf8(name_bytes).map_err(|_| ERR)?;
                    if found_sni.replace(s.to_string()).is_some() { return Err(ERR); }
                }
            }
        }
    }
    Ok(found_sni)
}

fn inspect_plain_http<R: Read>(reader: &mut R, mut buf: Vec<u8>, expected_host: &str, expected_port: u16) -> L7InspectResult {
    let (mut chunk, mut scan_from) = ([0u8; 4096], 0usize);
    let header_end = loop {
        if let Some(rel) = find_header_end_from(&buf, scan_from) { break rel; }
        if buf.len() >= MAX_HTTP_HEADER_BYTES { return blocked("L7_INVALID_HTTP"); }
        scan_from = buf.len().saturating_sub(3);
        let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(chunk.len());
        match read_chunk_retry(reader, &mut chunk[..max_read]) {
            Ok(0) => return blocked("L7_NON_HTTP_HTTPS_BLOCKED"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return blocked("L7_CLIENT_READ_TIMEOUT"),
        }
    };
    let (header_slice, rest_body) = buf.split_at(header_end);
    if has_mixed_header_newline(header_slice) { return blocked("L7_INVALID_HTTP"); }
    let Ok(header_text) = std::str::from_utf8(header_slice) else { return blocked("L7_NON_HTTP_HTTPS_BLOCKED"); };
    let mut lines = header_text.split('\n');
    let Some(raw_req) = lines.next() else { return blocked("L7_INVALID_HTTP"); };
    let req_line = raw_req.strip_suffix('\r').unwrap_or(raw_req);
    if req_line.contains('\r') || req_line.bytes().any(|b| b.is_ascii_control()) { return blocked("L7_INVALID_HTTP"); }
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) { return blocked("L7_NON_HTTP_HTTPS_BLOCKED"); }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.eq_ignore_ascii_case("CONNECT") { return blocked("L7_HTTP_METHOD_NOT_ALLOWED"); }
    if !ALLOWED_HTTP_METHODS.contains(&method) || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return blocked("L7_NON_HTTP_HTTPS_BLOCKED");
    }
    if target.as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://")) {
        let authority = target[7..].split(['/', '?', '#']).next().unwrap_or("");
        match parse_host_header_value(authority) {
            Some((uhost, uport)) if uhost == expected_host && uport.is_none_or(|p| p == expected_port) => {}
            Some(_) => return blocked("L7_HTTP_HOST_MISMATCH"),
            None => return blocked("L7_INVALID_HTTP"),
        }
    } else if target.contains("://") {
        return blocked("L7_INVALID_HTTP");
    }

    let raw_header_lines: Vec<&str> = lines.take_while(|raw| !raw.strip_suffix('\r').unwrap_or(raw).is_empty()).collect();
    let (verified_host, kept_headers, body_gate) = match validate_http_header_lines(
        &raw_header_lines, expected_host, expected_port, rest_body, true, version == "HTTP/1.1",
    ) {
        Ok((Some(h), kept, gate)) => (h, kept, gate),
        Ok((None, _, _)) => return blocked("L7_HTTP_HOST_MISSING"),
        Err(reason) => return blocked(reason),
    };
    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(req_line.as_bytes());
    rewritten.extend_from_slice(b"\r\n");
    for h in kept_headers { rewritten.extend_from_slice(h.as_bytes()); rewritten.extend_from_slice(b"\r\n"); }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(rest_body);
    L7InspectResult::AllowedHttp { host: verified_host, rewritten_initial: rewritten, body_gate }
}

fn validate_http_header_lines<'a>(
    raw_lines: &[&'a str],
    expected_host: &str,
    expected_port: u16,
    buffered_body: &[u8],
    require_host: bool,
    allow_transfer_encoding: bool,
) -> std::result::Result<(Option<String>, Vec<&'a str>, HttpRequestBodyGate), &'static str> {
    let (mut host_value, mut content_length, mut has_te) = (None, None, false);
    let mut kept = Vec::with_capacity(raw_lines.len());
    for raw in raw_lines {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() { break; }
        if line.contains('\r') || line.contains('\n') { return Err("L7_INVALID_HTTP"); }
        let (name, val) = line.split_once(':').ok_or("L7_INVALID_HTTP")?;
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || val.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7f)
        {
            return Err("L7_INVALID_HTTP");
        }
        let val_trim = val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("host") {
            if host_value.is_some() { return Err("L7_HTTP_DUPLICATE_HOST"); }
            let (hdr_host, hdr_port) = parse_host_header_value(val_trim).ok_or("L7_INVALID_HTTP")?;
            if hdr_host != expected_host || hdr_port.is_some_and(|p| p != expected_port) { return Err("L7_HTTP_HOST_MISMATCH"); }
            host_value = Some(hdr_host);
            kept.push(line);
        } else if name.eq_ignore_ascii_case("upgrade") {
            return Err("L7_HTTP_UPGRADE_BLOCKED");
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() || val_trim.is_empty() || !val_trim.bytes().all(|b| b.is_ascii_digit()) {
                return Err("L7_INVALID_HTTP");
            }
            content_length = Some(val_trim.parse::<u64>().map_err(|_| "L7_INVALID_HTTP")?);
            kept.push(line);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !allow_transfer_encoding || has_te || !val_trim.eq_ignore_ascii_case("chunked") { return Err("L7_INVALID_HTTP"); }
            has_te = true;
            kept.push(line);
        } else if !matches!(name.to_ascii_lowercase().as_str(), "connection" | "keep-alive" | "proxy-connection") {
            kept.push(line);
        }
    }
    if has_te && content_length.is_some() { return Err("L7_INVALID_HTTP"); }
    if require_host && host_value.is_none() { return Err("L7_HTTP_HOST_MISSING"); }
    let mut body_gate = if has_te { HttpRequestBodyGate::chunked() } else { HttpRequestBodyGate::fixed(content_length.unwrap_or(0)) };
    if !buffered_body.is_empty() { body_gate.consume(buffered_body)?; }
    Ok((host_value, kept, body_gate))
}

pub fn validate_http_proxy_headers(
    method: &str,
    version: &str,
    headers: &[String],
    expected_host: &str,
    expected_port: u16,
    buffered_body: &[u8],
) -> std::result::Result<(Vec<String>, HttpRequestBodyGate), &'static str> {
    if !ALLOWED_HTTP_METHODS.contains(&method) { return Err("L7_HTTP_METHOD_NOT_ALLOWED"); }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") { return Err("L7_INVALID_HTTP"); }
    let (norm_expected, is_11) = (norm_host(expected_host), version == "HTTP/1.1");
    let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
    let (_, kept, body_gate) = validate_http_header_lines(&refs, &norm_expected, expected_port, buffered_body, is_11, is_11)?;
    Ok((kept.into_iter().map(|h| format!("{h}\r\n")).collect(), body_gate))
}

fn is_valid_host_chars(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !host.starts_with('.') && !host.ends_with('.')
        && !host.contains("..") && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_nonzero_port(s: &str) -> Option<u16> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u16>().ok().filter(|&p| p != 0))?
}

pub fn parse_host_header_value(val: &str) -> Option<(String, Option<u16>)> {
    let s = val.trim();
    if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'@')) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_ascii_lowercase();
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() { return None; }
        let after = &rest[end + 1..];
        let port = if after.is_empty() { None } else { Some(parse_nonzero_port(after.strip_prefix(':')?)?) };
        return Some((host, port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') { return None; }
        let (port, norm) = (parse_nonzero_port(p)?, norm_host(h));
        return is_valid_host_chars(&norm).then_some((norm, Some(port)));
    }
    let norm = norm_host(s);
    is_valid_host_chars(&norm).then_some((norm, None))
}

pub(crate) fn find_header_end_from(buf: &[u8], start: usize) -> Option<usize> {
    for i in start.min(buf.len())..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") { return Some(i + 4); }
        if buf[i..].starts_with(b"\n\n") { return Some(i + 2); }
    }
    None
}

/// Returns true if a mixed `\n\r\n` empty line appears *before* the terminating header delimiter.
pub(crate) fn has_mixed_header_newline(header_slice: &[u8]) -> bool {
    let body = header_slice.strip_suffix(b"\r\n\r\n").or_else(|| header_slice.strip_suffix(b"\n\n")).unwrap_or(header_slice);
    body.windows(3).any(|w| w == b"\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sni_ext(host: &str) -> Vec<u8> {
        let (hb, list_len) = (host.as_bytes(), (3 + host.len()) as u16);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(list_len + 2).to_be_bytes());
        ext.extend_from_slice(&list_len.to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(hb.len() as u16).to_be_bytes());
        ext.extend_from_slice(hb);
        ext
    }

    fn build_tls_records(exts: &[u8], split_points: &[usize]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0xAA; 32]);
        body.extend_from_slice(&[0, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(exts);
        let n = body.len();
        let mut hs = vec![0x01, ((n >> 16) & 0xFF) as u8, ((n >> 8) & 0xFF) as u8, (n & 0xFF) as u8];
        hs.extend_from_slice(&body);
        let (mut wire, mut prev) = (Vec::new(), 0);
        for &pt in split_points.iter().chain(std::iter::once(&hs.len())) {
            if pt > prev && pt <= hs.len() {
                let part = &hs[prev..pt];
                wire.extend_from_slice(&[0x16, 0x03, 0x01]);
                wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
                wire.extend_from_slice(part);
                prev = pt;
            }
        }
        wire
    }

    fn build_tls_client_hello_record(sni: Option<&str>, fragment: bool) -> Vec<u8> {
        let mut exts = vec![0x00, 0x0b, 0x00, 0x02, 1, 0];
        if let Some(host) = sni { exts.extend_from_slice(&sni_ext(host)); }
        build_tls_records(&exts, if fragment { &[20] } else { &[] })
    }

    fn inspect(data: &[u8], mode: AllowedL7, host: &str, port: u16) -> L7InspectResult {
        inspect_stream_l7(&mut Cursor::new(data), mode, host, port)
    }

    #[test]
    fn l7_tls_sni_validation_and_fragmentation() {
        let good = build_tls_client_hello_record(Some("www.google.com"), false);
        match inspect(&good, AllowedL7::HttpsOnly, "www.google.com", 443) {
            L7InspectResult::AllowedHttps { sni, initial_bytes } => {
                assert_eq!(sni, "www.google.com");
                assert_eq!(initial_bytes, good);
            }
            other => panic!("expected AllowedHttps, got {other:?}"),
        }
        let frag = build_tls_client_hello_record(Some("WWW.GOOGLE.COM."), true);
        assert!(matches!(inspect(&frag, AllowedL7::HttpOrHttps, "www.google.com", 443), L7InspectResult::AllowedHttps { .. }));
        for (pkt, mode, port, reason) in [
            (build_tls_client_hello_record(Some("evil.example.com"), false), AllowedL7::HttpsOnly, 443, "L7_TLS_SNI_MISMATCH"),
            (build_tls_client_hello_record(None, false), AllowedL7::HttpsOnly, 443, "L7_TLS_SNI_MISSING"),
            (good, AllowedL7::HttpOnly, 80, "L7_HTTPS_NOT_ALLOWED"),
        ] {
            assert_eq!(inspect(&pkt, mode, "www.google.com", port), blocked(reason));
        }
    }

    #[test]
    fn l7_http_host_validation_anti_smuggling_and_non_http_blocking() {
        let raw = b"POST /api HTTP/1.1\r\nHost: www.google.com\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhello";
        match inspect(raw, AllowedL7::HttpOnly, "www.google.com", 80) {
            L7InspectResult::AllowedHttp { host, rewritten_initial, body_gate } => {
                assert_eq!(host, "www.google.com");
                assert!(body_gate.is_finished());
                let text = String::from_utf8(rewritten_initial).unwrap();
                assert!(text.contains("Connection: close\r\n\r\nhello") && !text.to_ascii_lowercase().contains("keep-alive"));
            }
            other => panic!("expected AllowedHttp, got {other:?}"),
        }
        for (req, mode, port, reason) in [
            (&b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n"[..], AllowedL7::HttpsOnly, 443, "L7_HTTP_NOT_ALLOWED"),
            (&b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_HTTP_HOST_MISMATCH"),
            (&b"GET / HTTP/1.1\r\nHost: www.google.com\r\nHost: evil.com\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_HTTP_DUPLICATE_HOST"),
            (&b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_HTTP_PIPELINING_BLOCKED"),
            (&b"GET / HTTP/1.1\r\nHost: www.google.com\r\nUpgrade: websocket\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_HTTP_UPGRADE_BLOCKED"),
            (&b"GET / HTTP/1.1\r\nHost : www.google.com\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_INVALID_HTTP"),
            (&b"GET / HTTP/1.1\r\nHost: www.google.com\rX-Evil: 1\r\n\r\n"[..], AllowedL7::HttpOrHttps, 80, "L7_INVALID_HTTP"),
        ] {
            assert_eq!(inspect(req, mode, "www.google.com", port), blocked(reason));
        }
        for raw_proto in [
            &b"SSH-2.0-OpenSSH_9.6p1\r\n"[..], &b"*1\r\n$4\r\nPING\r\n"[..], &b"EHLO attacker.com\r\n"[..],
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..], &[0x00, 0x01, 0x02, 0x03, 0x04][..], &[b'A', 0xFF, 0xFE, 0x00][..],
        ] {
            assert_eq!(inspect(raw_proto, AllowedL7::HttpsOnly, "www.google.com", 443), blocked("L7_NON_HTTP_HTTPS_BLOCKED"));
        }
        for invalid in ["", ".", "...", "[]", "[::1]:0", "a:b:80", "example.com:0", "a/b"] {
            assert_eq!(parse_host_header_value(invalid), None, "expected None for '{invalid}'");
        }
        assert_eq!(parse_host_header_value("[::1]:8443"), Some(("::1".to_string(), Some(8443))));
    }

    #[test]
    fn l7_pass3_delayed_pipelining_and_chunked_framing_blocked() {
        let hdr = b"POST /v1 HTTP/1.1\r\nHost: www.google.com\r\nContent-Length: 5\r\n\r\nhe";
        let L7InspectResult::AllowedHttp { mut body_gate, .. } = inspect(hdr, AllowedL7::HttpOnly, "www.google.com", 80) else { panic!("expected AllowedHttp"); };
        assert!(!body_gate.is_finished());
        body_gate.consume(b"llo").unwrap();
        assert!(body_gate.is_finished());
        assert_eq!(body_gate.consume(b"GET /evil HTTP/1.1\r\nHost: evil.com\r\n\r\n"), Err("L7_HTTP_PIPELINING_BLOCKED"));

        let chdr = b"POST /chunk HTTP/1.1\r\nHost: www.google.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhe";
        let L7InspectResult::AllowedHttp { body_gate: mut cgate, .. } = inspect(chdr, AllowedL7::HttpOnly, "www.google.com", 80) else { panic!("expected AllowedHttp"); };
        assert!(!cgate.is_finished());
        cgate.consume(b"llo\r\n0\r\nX-Trailer: ok\r\n\r\n").unwrap();
        assert!(cgate.is_finished());
        assert_eq!(cgate.consume(b"GET /second HTTP/1.1\r\nHost: evil.com\r\n\r\n"), Err("L7_HTTP_PIPELINING_BLOCKED"));
        assert_eq!(HttpRequestBodyGate::chunked().consume(b"ZZZ\r\n"), Err("L7_INVALID_HTTP"));
        assert_eq!(HttpRequestBodyGate::chunked().consume(b"2\r\nabXX"), Err("L7_INVALID_HTTP"));
    }

    #[test]
    fn l7_pass4_blocks_ech_duplicate_sni_trailer_smuggling_and_utf8_target() {
        let mut ech_exts = sni_ext("www.google.com");
        ech_exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);
        assert_eq!(inspect(&build_tls_records(&ech_exts, &[]), AllowedL7::HttpsOnly, "www.google.com", 443), blocked("L7_TLS_ECH_NOT_ALLOWED"));

        let mut dup_exts = sni_ext("www.google.com");
        dup_exts.extend_from_slice(&sni_ext("evil.example"));
        assert_eq!(inspect(&build_tls_records(&dup_exts, &[]), AllowedL7::HttpsOnly, "www.google.com", 443), blocked("L7_TLS_INVALID_CLIENT_HELLO"));
        assert_eq!(HttpRequestBodyGate::chunked().consume(b"0\r\nNotAHeaderLine\r\n\r\n"), Err("L7_INVALID_HTTP"));
        assert_eq!(HttpRequestBodyGate::chunked().consume(b"0\r\nContent-Length: 42\r\n\r\n"), Err("L7_INVALID_HTTP"));
        let utf8_req = "GET /你好世界 HTTP/1.1\r\nHost: www.google.com\r\n\r\n";
        assert!(matches!(inspect(utf8_req.as_bytes(), AllowedL7::HttpOnly, "www.google.com", 80), L7InspectResult::AllowedHttp { .. }));
    }

    #[test]
    fn l7_pass5_blocks_non_ows_control_bytes_and_reassembles_fragmented_tls() {
        for bad_req in [
            b"GET / HTTP/1.1\r\nHost: \x0bwww.google.com\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: www.google.com\x0c\r\n\r\n".as_slice(),
            "GET / HTTP/1.1\r\nHost: \u{00a0}www.google.com\r\n\r\n".as_bytes(),
            b"GET / HTTP/1.1\r\nHost: www.google.com\r\nX-Test: ok\x7f\r\n\r\n".as_slice(),
        ] {
            assert_eq!(inspect(bad_req, AllowedL7::HttpOnly, "www.google.com", 80), blocked("L7_INVALID_HTTP"));
        }
        let fragmented = build_tls_records(&sni_ext("www.google.com"), &[12, 31]);
        assert!(matches!(inspect(&fragmented, AllowedL7::HttpsOnly, "www.google.com", 443), L7InspectResult::AllowedHttps { ref sni, .. } if sni == "www.google.com"));
    }

    #[test]
    fn l7_pass6_allows_underscore_host_and_bounds_header_read() {
        let req = b"GET /health HTTP/1.1\r\nHost: my_service.internal\r\n\r\n";
        assert!(matches!(inspect(req, AllowedL7::HttpOnly, "my_service.internal", 80), L7InspectResult::AllowedHttp { ref host, .. } if host == "my_service.internal"));
        let mut huge = b"GET / HTTP/1.1\r\nHost: www.google.com\r\nX-Pad: ".to_vec();
        huge.resize(MAX_HTTP_HEADER_BYTES + 8192, b'a');
        let mut cur = Cursor::new(&huge[..]);
        assert_eq!(inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80), blocked("L7_INVALID_HTTP"));
        assert!(cur.position() as usize <= MAX_HTTP_HEADER_BYTES, "read {} > {MAX_HTTP_HEADER_BYTES}", cur.position());
    }
}
