use std::io::{ErrorKind, Read};

/// Effective Layer-7 protocol enforcement mode for an authorized CLI outbound connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedL7 {
    /// Raw Layer-4 TCP forwarding without L7 inspection (explicit `tcp://` or IP/CIDR rule).
    AnyTcp,
    /// Strictly Layer-7 plain HTTP/1.x with verified `Host` header.
    HttpOnly,
    /// Strictly Layer-7 HTTPS (TLS ClientHello with verified SNI).
    HttpsOnly,
    /// Strictly Layer-7 HTTP/1.x (verified `Host`) OR HTTPS (verified TLS SNI).
    HttpOrHttps,
}

/// Request body framing mode enforced after initial HTTP/1.x header inspection so a client
/// cannot smuggle a second pipelined HTTP request or raw tunnel payload on the same TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpRequestBodyGate {
    Fixed { remaining: u64 },
    Chunked(ChunkedBodyParser),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedBodyParser {
    state: ChunkedState,
    line_buf: Vec<u8>,
}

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
    pub fn fixed(content_length: u64) -> Self {
        Self::Fixed {
            remaining: content_length,
        }
    }

    pub fn chunked() -> Self {
        Self::Chunked(ChunkedBodyParser {
            state: ChunkedState::SizeLine,
            line_buf: Vec::new(),
        })
    }

    pub fn is_finished(&self) -> bool {
        match self {
            Self::Fixed { remaining } => *remaining == 0,
            Self::Chunked(p) => matches!(p.state, ChunkedState::Done),
        }
    }

    /// Validates incoming request-body bytes. Returns `Ok(true)` once the single HTTP request body
    /// has completely ended (caller must then close upstream write side), `Ok(false)` while more
    /// body bytes are still permitted, or `Err(reason)` on smuggling / framing violation.
    pub fn consume(&mut self, bytes: &[u8]) -> std::result::Result<bool, &'static str> {
        match self {
            Self::Fixed { remaining } => {
                if (bytes.len() as u64) > *remaining {
                    return Err("L7_HTTP_PIPELINING_BLOCKED");
                }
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
        let mut i = 0usize;
        while i < bytes.len() {
            match self.state {
                ChunkedState::Done => return Err("L7_HTTP_PIPELINING_BLOCKED"),
                ChunkedState::SizeLine => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\n' {
                        let Some(line) = self.line_buf.strip_suffix(b"\r") else {
                            return Err("L7_INVALID_HTTP");
                        };
                        // Reject bare CR or ASCII control bytes anywhere in chunk-size / chunk-ext.
                        if line
                            .iter()
                            .any(|&c| c == b'\r' || (c.is_ascii_control() && c != b'\t'))
                        {
                            return Err("L7_INVALID_HTTP");
                        }
                        let size_part = line.split(|&c| c == b';').next().unwrap_or(b"");
                        if size_part.is_empty()
                            || size_part.len() > 16
                            || !size_part.iter().all(u8::is_ascii_hexdigit)
                        {
                            return Err("L7_INVALID_HTTP");
                        }
                        let size_str = std::str::from_utf8(size_part).map_err(|_| "L7_INVALID_HTTP")?;
                        let size =
                            u64::from_str_radix(size_str, 16).map_err(|_| "L7_INVALID_HTTP")?;
                        self.line_buf.clear();
                        if size == 0 {
                            self.state = ChunkedState::TrailerLineStart;
                        } else {
                            self.state = ChunkedState::Data { remaining: size };
                        }
                    } else {
                        if self.line_buf.len() >= MAX_CHUNK_LINE {
                            return Err("L7_INVALID_HTTP");
                        }
                        self.line_buf.push(b);
                    }
                }
                ChunkedState::Data { ref mut remaining } => {
                    let avail = (bytes.len() - i) as u64;
                    let take = avail.min(*remaining);
                    i += take as usize;
                    *remaining -= take;
                    if *remaining == 0 {
                        self.state = ChunkedState::DataCr;
                    }
                }
                ChunkedState::DataCr => {
                    if bytes[i] != b'\r' {
                        return Err("L7_INVALID_HTTP");
                    }
                    i += 1;
                    self.state = ChunkedState::DataLf;
                }
                ChunkedState::DataLf => {
                    if bytes[i] != b'\n' {
                        return Err("L7_INVALID_HTTP");
                    }
                    i += 1;
                    self.state = ChunkedState::SizeLine;
                }
                ChunkedState::TrailerLineStart => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\r' {
                        self.state = ChunkedState::FinalLf;
                    } else if b == b'\n' || b.is_ascii_control() {
                        return Err("L7_INVALID_HTTP");
                    } else {
                        self.line_buf.clear();
                        self.line_buf.push(b);
                        self.state = ChunkedState::TrailerLineBody;
                    }
                }
                ChunkedState::TrailerLineBody => {
                    let b = bytes[i];
                    i += 1;
                    if b == b'\r' {
                        // Validate RFC 9112 trailer header syntax (`field-name ":" field-value`)
                        // and block forbidden routing/framing headers inside trailers so a smuggled
                        // request line cannot hide after `0\r\n`.
                        let line = std::str::from_utf8(&self.line_buf)
                            .map_err(|_| "L7_INVALID_HTTP")?;
                        let Some((name, _val)) = line.split_once(':') else {
                            return Err("L7_INVALID_HTTP");
                        };
                        if name.is_empty()
                            || name
                                .bytes()
                                .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
                            || name.eq_ignore_ascii_case("host")
                            || name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("transfer-encoding")
                            || name.eq_ignore_ascii_case("connection")
                            || name.eq_ignore_ascii_case("upgrade")
                            || name.eq_ignore_ascii_case("keep-alive")
                            || name.eq_ignore_ascii_case("proxy-connection")
                        {
                            return Err("L7_INVALID_HTTP");
                        }
                        self.line_buf.clear();
                        self.state = ChunkedState::TrailerLineCr;
                    } else if b == b'\n' || (b.is_ascii_control() && b != b'\t') {
                        return Err("L7_INVALID_HTTP");
                    } else {
                        if self.line_buf.len() >= MAX_TRAILER_LINE {
                            return Err("L7_INVALID_HTTP");
                        }
                        self.line_buf.push(b);
                    }
                }
                ChunkedState::TrailerLineCr => {
                    if bytes[i] != b'\n' {
                        return Err("L7_INVALID_HTTP");
                    }
                    i += 1;
                    self.state = ChunkedState::TrailerLineStart;
                }
                ChunkedState::FinalLf => {
                    if bytes[i] != b'\n' {
                        return Err("L7_INVALID_HTTP");
                    }
                    i += 1;
                    self.state = ChunkedState::Done;
                }
            }
        }
        Ok(matches!(self.state, ChunkedState::Done))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7InspectResult {
    /// Allowed plaintext HTTP/1.x request; contains rewritten header bytes (`Connection: close`) +
    /// any already-read body bytes + framing gate enforcing exact single-request body termination.
    AllowedHttp {
        host: String,
        rewritten_initial: Vec<u8>,
        body_gate: HttpRequestBodyGate,
    },
    /// Allowed HTTPS TLS ClientHello; contains exact original ClientHello bytes to forward upstream untouched.
    AllowedHttps {
        sni: String,
        initial_bytes: Vec<u8>,
    },
    /// Rejected at Layer 7 before connecting upstream.
    Blocked {
        reason: &'static str,
    },
}

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_TLS_HELLO_BYTES: usize = 32 * 1024;
/// Allows TLS record framing overhead (5-byte headers across fragmented records) on top of
/// `MAX_TLS_HELLO_BYTES` so legitimate large ClientHellos are never falsely rejected.
const MAX_TLS_WIRE_BYTES: usize = MAX_TLS_HELLO_BYTES + 2048;
const ALLOWED_HTTP_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE",
];

/// Reads the initial protocol frame from `reader` and verifies that it strictly obeys `allowed_l7`
/// and matches `expected_host` / `expected_port` (preventing protocol smuggling, Host spoofing,
/// TLS SNI domain fronting, and HTTP/1.1 keep-alive host switching).
pub fn inspect_stream_l7<R: Read>(
    reader: &mut R,
    allowed_l7: AllowedL7,
    expected_host: &str,
    expected_port: u16,
) -> L7InspectResult {
    let norm_expected = expected_host.trim_end_matches('.').to_ascii_lowercase();
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];

    // Read at least 3 bytes to classify TLS ClientHello vs HTTP/1.x vs non-HTTP/HTTPS
    while buf.len() < 3 {
        match read_chunk_retry(reader, &mut chunk) {
            Ok(0) => {
                return L7InspectResult::Blocked {
                    reason: "L7_EMPTY_CLIENT_STREAM",
                };
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {
                return L7InspectResult::Blocked {
                    reason: "L7_CLIENT_READ_TIMEOUT",
                };
            }
        }
    }

    // 1) TLS Record Header detection: ContentType=0x16 (Handshake), LegacyVersion=0x03 0x00..=0x04
    if buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        if !matches!(allowed_l7, AllowedL7::HttpsOnly | AllowedL7::HttpOrHttps) {
            return L7InspectResult::Blocked {
                reason: "L7_HTTPS_NOT_ALLOWED",
            };
        }
        return inspect_tls_client_hello(reader, buf, &norm_expected);
    }

    // 2) Plaintext HTTP/1.x detection: first byte must be ASCII uppercase method letter
    if buf[0].is_ascii_uppercase() {
        if !matches!(allowed_l7, AllowedL7::HttpOnly | AllowedL7::HttpOrHttps) {
            // Confirm whether it's actually HTTP vs arbitrary ASCII (e.g. `SSH-2.0-...`)
            if starts_like_http_method(&buf) {
                return L7InspectResult::Blocked {
                    reason: "L7_HTTP_NOT_ALLOWED",
                };
            }
            return L7InspectResult::Blocked {
                reason: "L7_NON_HTTP_HTTPS_BLOCKED",
            };
        }
        return inspect_plain_http(reader, buf, &norm_expected, expected_port);
    }

    L7InspectResult::Blocked {
        reason: "L7_NON_HTTP_HTTPS_BLOCKED",
    }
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
    let ascii_len = buf
        .iter()
        .take(10)
        .take_while(|b| b.is_ascii_uppercase())
        .count();
    if ascii_len == 0 {
        return false;
    }
    let prefix = std::str::from_utf8(&buf[..ascii_len]).unwrap_or("");
    if ascii_len == buf.len() {
        ALLOWED_HTTP_METHODS.iter().any(|m| m.starts_with(prefix))
    } else {
        buf[ascii_len] == b' ' && ALLOWED_HTTP_METHODS.contains(&prefix)
    }
}

fn inspect_tls_client_hello<R: Read>(
    reader: &mut R,
    mut buf: Vec<u8>,
    expected_host: &str,
) -> L7InspectResult {
    let mut chunk = [0u8; 4096];
    let mut assembler = TlsHelloAssembler::default();

    // Incrementally reassemble TLS record(s) with O(N) total copies until ClientHello completes.
    loop {
        if buf.len() >= 5 {
            match assembler.advance(&buf) {
                TlsFraming::Complete(hello_body) => {
                    return match parse_sni_from_client_hello(&hello_body) {
                        Ok(Some(sni)) => {
                            let norm_sni = sni.trim_end_matches('.').to_ascii_lowercase();
                            if norm_sni == expected_host {
                                L7InspectResult::AllowedHttps {
                                    sni: norm_sni,
                                    initial_bytes: buf,
                                }
                            } else {
                                L7InspectResult::Blocked {
                                    reason: "L7_TLS_SNI_MISMATCH",
                                }
                            }
                        }
                        Ok(None) => L7InspectResult::Blocked {
                            reason: "L7_TLS_SNI_MISSING",
                        },
                        Err(reason) => L7InspectResult::Blocked { reason },
                    };
                }
                TlsFraming::NeedMore => {}
                TlsFraming::Invalid(reason) => return L7InspectResult::Blocked { reason },
            }
        }

        if buf.len() >= MAX_TLS_WIRE_BYTES {
            return L7InspectResult::Blocked {
                reason: "L7_TLS_INVALID_CLIENT_HELLO",
            };
        }

        let max_read = (MAX_TLS_WIRE_BYTES - buf.len()).min(chunk.len());
        match read_chunk_retry(reader, &mut chunk[..max_read]) {
            Ok(0) => {
                return L7InspectResult::Blocked {
                    reason: "L7_TLS_INVALID_CLIENT_HELLO",
                };
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {
                return L7InspectResult::Blocked {
                    reason: "L7_CLIENT_READ_TIMEOUT",
                };
            }
        }
    }
}

enum TlsFraming {
    Complete(Vec<u8>),
    NeedMore,
    Invalid(&'static str),
}

/// Incremental O(N) reassembler for fragmented TLS Handshake records (0x16) containing a
/// `ClientHello` handshake message.
#[derive(Default)]
struct TlsHelloAssembler {
    offset: usize,
    handshake_stream: Vec<u8>,
    expected_hello_total: Option<usize>,
}

impl TlsHelloAssembler {
    fn advance(&mut self, buf: &[u8]) -> TlsFraming {
        while self.offset < buf.len() {
            if buf.len() - self.offset < 5 {
                return TlsFraming::NeedMore;
            }
            let rec_type = buf[self.offset];
            let ver_maj = buf[self.offset + 1];
            let ver_min = buf[self.offset + 2];
            let rec_len = u16::from_be_bytes([buf[self.offset + 3], buf[self.offset + 4]]) as usize;

            if rec_type != 0x16
                || ver_maj != 0x03
                || ver_min > 0x04
                || rec_len == 0
                || rec_len > 16384
            {
                return TlsFraming::Invalid("L7_TLS_INVALID_CLIENT_HELLO");
            }
            if buf.len() - self.offset < 5 + rec_len {
                return TlsFraming::NeedMore;
            }

            self.handshake_stream
                .extend_from_slice(&buf[self.offset + 5..self.offset + 5 + rec_len]);
            self.offset += 5 + rec_len;

            if self.expected_hello_total.is_none() && self.handshake_stream.len() >= 4 {
                let hs_type = self.handshake_stream[0];
                if hs_type != 0x01 {
                    return TlsFraming::Invalid("L7_TLS_INVALID_CLIENT_HELLO");
                }
                let hs_len = ((self.handshake_stream[1] as usize) << 16)
                    | ((self.handshake_stream[2] as usize) << 8)
                    | (self.handshake_stream[3] as usize);
                if !(38..=MAX_TLS_HELLO_BYTES).contains(&hs_len) {
                    return TlsFraming::Invalid("L7_TLS_INVALID_CLIENT_HELLO");
                }
                self.expected_hello_total = Some(4 + hs_len);
            }

            if let Some(total) = self.expected_hello_total
                && self.handshake_stream.len() >= total
            {
                return TlsFraming::Complete(self.handshake_stream[4..total].to_vec());
            }
        }

        TlsFraming::NeedMore
    }
}

/// Parses RFC 5246 / RFC 8446 `ClientHello` body and extracts the `server_name` (SNI, type 0x0000).
pub fn parse_sni_from_client_hello(body: &[u8]) -> std::result::Result<Option<String>, &'static str> {
    let mut pos = 0usize;

    // 1) legacy_version (2B) + random (32B)
    if body.len() < 34 {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    if body[0] != 0x03 || body[1] > 0x04 {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    pos += 34;

    // 2) legacy_session_id (1B len + bytes)
    if pos >= body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len > body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    pos += sid_len;

    // 3) cipher_suites (2B len + bytes, non-empty and even length)
    if pos + 2 > body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || pos + cs_len > body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    pos += cs_len;

    // 4) legacy_compression_methods (1B len + bytes, non-empty)
    if pos >= body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    let comp_len = body[pos] as usize;
    pos += 1;
    if comp_len == 0 || pos + comp_len > body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    pos += comp_len;

    // 5) Extensions (optional if ClientHello ends right here -> no SNI)
    if pos == body.len() {
        return Ok(None);
    }
    if pos + 2 > body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + ext_total != body.len() {
        return Err("L7_TLS_INVALID_CLIENT_HELLO");
    }

    let ext_end = pos + ext_total;
    let mut found_sni: Option<String> = None;
    let mut seen_sni_ext = false;
    while pos < ext_end {
        if pos + 4 > ext_end {
            return Err("L7_TLS_INVALID_CLIENT_HELLO");
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return Err("L7_TLS_INVALID_CLIENT_HELLO");
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        // Block TLS 1.3 Encrypted Client Hello (ECH, 0xfe0d) so an allowlisted outer SNI cannot
        // conceal a forbidden inner SNI on ECH-capable CDNs.
        if ext_type == 0xfe0d {
            return Err("L7_TLS_ECH_NOT_ALLOWED");
        }

        if ext_type == 0x0000 {
            if seen_sni_ext {
                return Err("L7_TLS_INVALID_CLIENT_HELLO");
            }
            seen_sni_ext = true;
            // server_name extension (RFC 6066 §3): ServerNameList
            if ext_data.len() < 2 {
                return Err("L7_TLS_INVALID_CLIENT_HELLO");
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if list_len == 0 || 2 + list_len != ext_data.len() {
                return Err("L7_TLS_INVALID_CLIENT_HELLO");
            }
            let mut lpos = 2usize;
            while lpos < ext_data.len() {
                if lpos + 3 > ext_data.len() {
                    return Err("L7_TLS_INVALID_CLIENT_HELLO");
                }
                let name_type = ext_data[lpos];
                let name_len = u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > ext_data.len() || name_len == 0 {
                    return Err("L7_TLS_INVALID_CLIENT_HELLO");
                }
                if name_type == 0x00 {
                    let s = std::str::from_utf8(&ext_data[lpos..lpos + name_len])
                        .map_err(|_| "L7_TLS_INVALID_CLIENT_HELLO")?;
                    if found_sni.is_some() {
                        return Err("L7_TLS_INVALID_CLIENT_HELLO");
                    }
                    found_sni = Some(s.to_string());
                }
                lpos += name_len;
            }
        }
    }

    Ok(found_sni)
}

fn inspect_plain_http<R: Read>(
    reader: &mut R,
    mut buf: Vec<u8>,
    expected_host: &str,
    expected_port: u16,
) -> L7InspectResult {
    let mut chunk = [0u8; 4096];
    let mut scan_from = 0usize;
    let header_end = loop {
        if let Some(rel_pos) = find_header_end(&buf[scan_from..]) {
            break scan_from + rel_pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return L7InspectResult::Blocked {
                reason: "L7_INVALID_HTTP",
            };
        }
        scan_from = buf.len().saturating_sub(3);
        let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(chunk.len());
        match read_chunk_retry(reader, &mut chunk[..max_read]) {
            Ok(0) => {
                return L7InspectResult::Blocked {
                    reason: "L7_NON_HTTP_HTTPS_BLOCKED",
                };
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {
                return L7InspectResult::Blocked {
                    reason: "L7_CLIENT_READ_TIMEOUT",
                };
            }
        }
    };

    let (header_slice, rest_body) = buf.split_at(header_end);
    if has_mixed_header_newline(header_slice) {
        return L7InspectResult::Blocked {
            reason: "L7_INVALID_HTTP",
        };
    }
    let Ok(header_text) = std::str::from_utf8(header_slice) else {
        return L7InspectResult::Blocked {
            reason: "L7_NON_HTTP_HTTPS_BLOCKED",
        };
    };

    let mut lines = header_text.split('\n');
    let Some(raw_req_line) = lines.next() else {
        return L7InspectResult::Blocked {
            reason: "L7_INVALID_HTTP",
        };
    };
    let req_line = raw_req_line.strip_suffix('\r').unwrap_or(raw_req_line);
    if req_line.contains('\r') || req_line.bytes().any(|b| b.is_ascii_control()) {
        return L7InspectResult::Blocked {
            reason: "L7_INVALID_HTTP",
        };
    }
    // RFC 9112 §3: request-line components MUST be separated by single SP (0x20), never tabs/vtabs.
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return L7InspectResult::Blocked {
            reason: "L7_NON_HTTP_HTTPS_BLOCKED",
        };
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    if method.eq_ignore_ascii_case("CONNECT") {
        return L7InspectResult::Blocked {
            reason: "L7_HTTP_METHOD_NOT_ALLOWED",
        };
    }
    if !ALLOWED_HTTP_METHODS.contains(&method) {
        return L7InspectResult::Blocked {
            reason: "L7_NON_HTTP_HTTPS_BLOCKED",
        };
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return L7InspectResult::Blocked {
            reason: "L7_NON_HTTP_HTTPS_BLOCKED",
        };
    }

    // If absolute-form URI was sent on the request line, verify its authority matches expected_host:expected_port
    if target
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        let rest_uri = &target[7..];
        let authority = rest_uri.split(['/', '?', '#']).next().unwrap_or("");
        match parse_host_header_value(authority) {
            Some((uhost, uport)) => {
                if uhost != expected_host || uport.is_some_and(|p| p != expected_port) {
                    return L7InspectResult::Blocked {
                        reason: "L7_HTTP_HOST_MISMATCH",
                    };
                }
            }
            None => {
                return L7InspectResult::Blocked {
                    reason: "L7_INVALID_HTTP",
                };
            }
        }
    } else if target.contains("://") {
        return L7InspectResult::Blocked {
            reason: "L7_INVALID_HTTP",
        };
    }

    let raw_header_lines: Vec<&str> = lines
        .take_while(|raw| !raw.strip_suffix('\r').unwrap_or(raw).is_empty())
        .collect();
    let (verified_host, kept_headers, body_gate) = match validate_http_header_lines(
        &raw_header_lines,
        expected_host,
        expected_port,
        rest_body,
        true,
        version == "HTTP/1.1",
    ) {
        Ok((Some(h), kept, gate)) => (h, kept, gate),
        Ok((None, _, _)) => {
            return L7InspectResult::Blocked {
                reason: "L7_HTTP_HOST_MISSING",
            };
        }
        Err(reason) => return L7InspectResult::Blocked { reason },
    };

    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(req_line.as_bytes());
    rewritten.extend_from_slice(b"\r\n");
    for h in kept_headers {
        rewritten.extend_from_slice(h.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(rest_body);

    L7InspectResult::AllowedHttp {
        host: verified_host,
        rewritten_initial: rewritten,
        body_gate,
    }
}

/// Shared RFC 9112 HTTP/1.x header validator: enforces strict header field-name syntax
/// (rejecting whitespace before `:` and bare `\r`), exact `Host` matching, anti-CL.TE smuggling,
/// strict `Content-Length` digits, sole `Transfer-Encoding: chunked`, Upgrade blocking,
/// pipelining detection, and hop-by-hop `Connection` stripping.
fn validate_http_header_lines<'a>(
    raw_lines: &[&'a str],
    expected_host: &str,
    expected_port: u16,
    buffered_body: &[u8],
    require_host: bool,
    allow_transfer_encoding: bool,
) -> std::result::Result<(Option<String>, Vec<&'a str>, HttpRequestBodyGate), &'static str> {
    let mut host_value: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut has_transfer_encoding = false;
    let mut kept_headers = Vec::with_capacity(raw_lines.len());

    for raw in raw_lines {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.contains('\r') || line.contains('\n') {
            return Err("L7_INVALID_HTTP");
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("L7_INVALID_HTTP");
        };
        // RFC 9112 §5.1 / RFC 9110 §5.5:
        // - Field-name must be a non-empty visible ASCII token (no whitespace or control bytes).
        // - Field-value must contain only visible ASCII (0x21..=0x7E), SP (0x20), or HTAB (0x09);
        //   reject control chars (\x0b VTAB, \x0c FF, \0 NUL, DEL) and non-ASCII bytes (e.g. NBSP)
        //   that Unicode `str::trim()` would silently strip and enable CL/TE/Host smuggling.
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f)
            || val
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b >= 0x7f)
        {
            return Err("L7_INVALID_HTTP");
        }
        let val_trim = val.trim_matches([' ', '\t']);

        if name.eq_ignore_ascii_case("host") {
            if host_value.is_some() {
                return Err("L7_HTTP_DUPLICATE_HOST");
            }
            let Some((hdr_host, hdr_port)) = parse_host_header_value(val_trim) else {
                return Err("L7_INVALID_HTTP");
            };
            if hdr_host != expected_host || hdr_port.is_some_and(|p| p != expected_port) {
                return Err("L7_HTTP_HOST_MISMATCH");
            }
            host_value = Some(hdr_host);
            kept_headers.push(line);
        } else if name.eq_ignore_ascii_case("upgrade") {
            return Err("L7_HTTP_UPGRADE_BLOCKED");
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || val_trim.is_empty()
                || !val_trim.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("L7_INVALID_HTTP");
            }
            let cl = val_trim.parse::<u64>().map_err(|_| "L7_INVALID_HTTP")?;
            content_length = Some(cl);
            kept_headers.push(line);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 §6.1: HTTP/1.0 does not define Transfer-Encoding; reject duplicate or non-chunked TE.
            if !allow_transfer_encoding
                || has_transfer_encoding
                || !val_trim.eq_ignore_ascii_case("chunked")
            {
                return Err("L7_INVALID_HTTP");
            }
            has_transfer_encoding = true;
            kept_headers.push(line);
        } else if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            // Stripped so `Connection: close` is strictly enforced (prevents keep-alive Host switching)
        } else {
            kept_headers.push(line);
        }
    }

    // Reject CL.TE smuggling
    if has_transfer_encoding && content_length.is_some() {
        return Err("L7_INVALID_HTTP");
    }
    if require_host && host_value.is_none() {
        return Err("L7_HTTP_HOST_MISSING");
    }

    let mut body_gate = if has_transfer_encoding {
        HttpRequestBodyGate::chunked()
    } else {
        HttpRequestBodyGate::fixed(content_length.unwrap_or(0))
    };
    if !buffered_body.is_empty() {
        body_gate.consume(buffered_body)?;
    }

    Ok((host_value, kept_headers, body_gate))
}

/// Validates a plaintext HTTP proxy request's `Host` header against the authorized target host & port.
pub fn validate_http_proxy_headers(
    method: &str,
    version: &str,
    headers: &[String],
    expected_host: &str,
    expected_port: u16,
    buffered_body: &[u8],
) -> std::result::Result<(Vec<String>, HttpRequestBodyGate), &'static str> {
    if !ALLOWED_HTTP_METHODS.contains(&method) {
        return Err("L7_HTTP_METHOD_NOT_ALLOWED");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("L7_INVALID_HTTP");
    }

    let norm_expected = expected_host.trim_end_matches('.').to_ascii_lowercase();
    let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
    let (_, kept, body_gate) = validate_http_header_lines(
        &refs,
        &norm_expected,
        expected_port,
        buffered_body,
        version == "HTTP/1.1",
        version == "HTTP/1.1",
    )?;
    Ok((kept.into_iter().map(|h| format!("{h}\r\n")).collect(), body_gate))
}

fn is_valid_host_chars(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn parse_host_header_value(val: &str) -> Option<(String, Option<u16>)> {
    let s = val.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'/' | b'@'))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_ascii_lowercase();
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, Some(port)));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        let norm = h.trim_end_matches('.').to_ascii_lowercase();
        if port == 0 || !is_valid_host_chars(&norm) {
            return None;
        }
        return Some((norm, Some(port)));
    }
    let norm = s.trim_end_matches('.').to_ascii_lowercase();
    if !is_valid_host_chars(&norm) {
        return None;
    }
    Some((norm, None))
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<usize> {
    find_header_end_from(buf, 0)
}

pub(crate) fn find_header_end_from(buf: &[u8], start: usize) -> Option<usize> {
    let from = start.min(buf.len());
    for i in from..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
    }
    None
}

/// Returns true if a mixed `\n\r\n` empty line appears *before* the terminating header delimiter
/// (header truncation smuggling where `find_header_end` skips past `\n\r\n` while line split stops early).
pub(crate) fn has_mixed_header_newline(header_slice: &[u8]) -> bool {
    let header_body = header_slice
        .strip_suffix(b"\r\n\r\n")
        .or_else(|| header_slice.strip_suffix(b"\n\n"))
        .unwrap_or(header_slice);
    header_body.windows(3).any(|w| w == b"\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_tls_client_hello_record(sni: Option<&str>, fragment: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        // Add a dummy extension before SNI (e.g. ec_point_formats 0x000b)
        exts.extend_from_slice(&0x000bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&[1, 0]);

        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let list_len = (1 + 2 + host_bytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(host_bytes);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut wire = Vec::new();
        if fragment && hs.len() > 20 {
            let (p1, p2) = hs.split_at(20);
            for part in [p1, p2] {
                wire.extend_from_slice(&[0x16, 0x03, 0x01]);
                wire.extend_from_slice(&(part.len() as u16).to_be_bytes());
                wire.extend_from_slice(part);
            }
        } else {
            wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            wire.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            wire.extend_from_slice(&hs);
        }
        wire
    }

    #[test]
    fn l7_tls_sni_validation_and_fragmentation() {
        let good = build_tls_client_hello_record(Some("www.google.com"), false);
        let mut cur = Cursor::new(good.clone());
        match inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443) {
            L7InspectResult::AllowedHttps { sni, initial_bytes } => {
                assert_eq!(sni, "www.google.com");
                assert_eq!(initial_bytes, good);
            }
            other => panic!("expected AllowedHttps, got {other:?}"),
        }

        // Fragmented across two TLS records + uppercase SNI
        let frag = build_tls_client_hello_record(Some("WWW.GOOGLE.COM."), true);
        let mut cur = Cursor::new(frag);
        assert!(matches!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 443),
            L7InspectResult::AllowedHttps { .. }
        ));

        // Spoofed SNI (domain fronting) -> MUST BLOCK!
        let spoof = build_tls_client_hello_record(Some("evil.example.com"), false);
        let mut cur = Cursor::new(spoof);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::Blocked {
                reason: "L7_TLS_SNI_MISMATCH"
            }
        );

        // Missing SNI -> MUST BLOCK!
        let no_sni = build_tls_client_hello_record(None, false);
        let mut cur = Cursor::new(no_sni);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::Blocked {
                reason: "L7_TLS_SNI_MISSING"
            }
        );

        // TLS attempted on HttpOnly rule -> MUST BLOCK!
        let mut cur = Cursor::new(good);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_HTTPS_NOT_ALLOWED"
            }
        );
    }

    #[test]
    fn l7_http_host_validation_anti_smuggling_and_non_http_blocking() {
        // Valid HTTP/1.1 with Keep-Alive rewritten to Connection: close + body preserved
        let raw = b"POST /api HTTP/1.1\r\nHost: www.google.com\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhello";
        let mut cur = Cursor::new(&raw[..]);
        match inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80) {
            L7InspectResult::AllowedHttp {
                host,
                rewritten_initial,
                body_gate,
            } => {
                assert_eq!(host, "www.google.com");
                assert!(body_gate.is_finished());
                let text = String::from_utf8(rewritten_initial).unwrap();
                assert!(text.contains("Connection: close\r\n\r\nhello"));
                assert!(!text.to_ascii_lowercase().contains("keep-alive"));
            }
            other => panic!("expected AllowedHttp, got {other:?}"),
        }

        // Plain HTTP attempted on HttpsOnly rule -> MUST BLOCK!
        let get_ok = b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n";
        let mut cur = Cursor::new(&get_ok[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::Blocked {
                reason: "L7_HTTP_NOT_ALLOWED"
            }
        );

        // Spoofed Host header -> MUST BLOCK!
        let spoof_host = b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n";
        let mut cur = Cursor::new(&spoof_host[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_HTTP_HOST_MISMATCH"
            }
        );

        // Duplicate Host header -> MUST BLOCK!
        let dup_host = b"GET / HTTP/1.1\r\nHost: www.google.com\r\nHost: evil.com\r\n\r\n";
        let mut cur = Cursor::new(&dup_host[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_HTTP_DUPLICATE_HOST"
            }
        );

        // HTTP/1.1 pipelined second request trying to switch Host -> MUST BLOCK!
        let pipelined = b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\nGET / HTTP/1.1\r\nHost: evil.com\r\n\r\n";
        let mut cur = Cursor::new(&pipelined[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_HTTP_PIPELINING_BLOCKED"
            }
        );

        // Upgrade tunnel smuggling -> MUST BLOCK!
        let upgrade = b"GET / HTTP/1.1\r\nHost: www.google.com\r\nUpgrade: websocket\r\n\r\n";
        let mut cur = Cursor::new(&upgrade[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_HTTP_UPGRADE_BLOCKED"
            }
        );

        // Non-HTTP/HTTPS protocols (SSH, Redis, raw binary, invalid UTF-8) -> MUST BLOCK!
        for raw_proto in [
            &b"SSH-2.0-OpenSSH_9.6p1\r\n"[..],
            &b"*1\r\n$4\r\nPING\r\n"[..],
            &b"EHLO attacker.com\r\n"[..],
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &[0x00, 0x01, 0x02, 0x03, 0x04][..],
            &[b'A', 0xFF, 0xFE, 0x00][..],
        ] {
            let mut cur = Cursor::new(raw_proto);
            assert_eq!(
                inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
                L7InspectResult::Blocked {
                    reason: "L7_NON_HTTP_HTTPS_BLOCKED"
                }
            );
        }

        // RFC 9112 §5.1 whitespace before `:` and bare `\r` -> MUST BLOCK!
        for bad_http in [
            &b"GET / HTTP/1.1\r\nHost : www.google.com\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: www.google.com\rX-Evil: 1\r\n\r\n"[..],
        ] {
            let mut cur = Cursor::new(bad_http);
            assert_eq!(
                inspect_stream_l7(&mut cur, AllowedL7::HttpOrHttps, "www.google.com", 80),
                L7InspectResult::Blocked {
                    reason: "L7_INVALID_HTTP"
                }
            );
        }

        // Strict parse_host_header_value edge cases
        for invalid in ["", ".", "...", "[]", "[::1]:0", "a:b:80", "example.com:0", "a/b"] {
            assert_eq!(parse_host_header_value(invalid), None, "expected None for '{invalid}'");
        }
        assert_eq!(
            parse_host_header_value("[::1]:8443"),
            Some(("::1".to_string(), Some(8443)))
        );
    }

    #[test]
    fn l7_pass3_delayed_pipelining_and_chunked_framing_blocked() {
        // 1) Fixed Content-Length body split across TCP writes: valid exact body succeeds,
        //    then any delayed second pipelined request is immediately rejected.
        let hdr = b"POST /v1 HTTP/1.1\r\nHost: www.google.com\r\nContent-Length: 5\r\n\r\nhe";
        let mut cur = Cursor::new(&hdr[..]);
        let mut gate = match inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80)
        {
            L7InspectResult::AllowedHttp { body_gate, .. } => body_gate,
            other => panic!("expected AllowedHttp, got {other:?}"),
        };
        assert!(!gate.is_finished());
        gate.consume(b"llo").unwrap();
        assert!(gate.is_finished());
        assert_eq!(
            gate.consume(b"GET /evil HTTP/1.1\r\nHost: evil.com\r\n\r\n"),
            Err("L7_HTTP_PIPELINING_BLOCKED")
        );

        // 2) Chunked transfer encoding split across writes: valid chunks + trailers succeed,
        //    trailing pipelined request after final CRLF is blocked.
        let chdr = b"POST /chunk HTTP/1.1\r\nHost: www.google.com\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhe";
        let mut cur = Cursor::new(&chdr[..]);
        let mut cgate =
            match inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80) {
                L7InspectResult::AllowedHttp { body_gate, .. } => body_gate,
                other => panic!("expected AllowedHttp, got {other:?}"),
            };
        assert!(!cgate.is_finished());
        cgate.consume(b"llo\r\n0\r\nX-Trailer: ok\r\n\r\n").unwrap();
        assert!(cgate.is_finished());
        assert_eq!(
            cgate.consume(b"GET /second HTTP/1.1\r\nHost: evil.com\r\n\r\n"),
            Err("L7_HTTP_PIPELINING_BLOCKED")
        );

        // 3) Malformed chunked framing (non-hex size or invalid chunk terminator) is rejected.
        let mut bad_hex = HttpRequestBodyGate::chunked();
        assert_eq!(bad_hex.consume(b"ZZZ\r\n"), Err("L7_INVALID_HTTP"));

        let mut bad_term = HttpRequestBodyGate::chunked();
        assert_eq!(bad_term.consume(b"2\r\nabXX"), Err("L7_INVALID_HTTP"));
    }

    #[test]
    fn l7_pass4_blocks_ech_duplicate_sni_trailer_smuggling_and_utf8_target() {
        fn build_tls_client_hello(exts: &[u8]) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
            body.extend_from_slice(&[0x11; 32]); // random
            body.push(0); // session_id_len = 0
            body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
            body.extend_from_slice(&[0x01, 0x00]); // compression null
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);

            let mut hs = Vec::new();
            hs.push(0x01); // ClientHello
            let blen = body.len();
            hs.push(((blen >> 16) & 0xff) as u8);
            hs.push(((blen >> 8) & 0xff) as u8);
            hs.push((blen & 0xff) as u8);
            hs.extend_from_slice(&body);

            let mut rec = Vec::new();
            rec.extend_from_slice(&[0x16, 0x03, 0x01]);
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        }

        fn sni_ext(host: &str) -> Vec<u8> {
            let hb = host.as_bytes();
            let list_len = 3 + hb.len();
            let mut ext = Vec::new();
            ext.extend_from_slice(&0x0000u16.to_be_bytes());
            ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
            ext.extend_from_slice(&(list_len as u16).to_be_bytes());
            ext.push(0x00); // host_name
            ext.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            ext.extend_from_slice(hb);
            ext
        }

        // 1) TLS 1.3 ECH extension (0xfe0d) alongside allowed outer SNI MUST be blocked!
        let mut ech_exts = sni_ext("www.google.com");
        ech_exts.extend_from_slice(&0xfe0du16.to_be_bytes());
        ech_exts.extend_from_slice(&4u16.to_be_bytes());
        ech_exts.extend_from_slice(&[0x00, 0x01, 0x02, 0x03]);
        let ech_hello = build_tls_client_hello(&ech_exts);
        let mut cur = Cursor::new(&ech_hello[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::Blocked {
                reason: "L7_TLS_ECH_NOT_ALLOWED"
            }
        );

        // 2) Duplicate 0x0000 SNI extensions MUST be blocked!
        let mut dup_exts = sni_ext("www.google.com");
        dup_exts.extend_from_slice(&sni_ext("evil.example"));
        let dup_hello = build_tls_client_hello(&dup_exts);
        let mut cur = Cursor::new(&dup_hello[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::Blocked {
                reason: "L7_TLS_INVALID_CLIENT_HELLO"
            }
        );

        // 3) Chunked trailer smuggling (malformed trailer or forbidden Content-Length trailer) MUST be blocked!
        let mut bad_trailer = HttpRequestBodyGate::chunked();
        assert_eq!(
            bad_trailer.consume(b"0\r\nNotAHeaderLine\r\n\r\n"),
            Err("L7_INVALID_HTTP")
        );
        let mut smuggle_trailer = HttpRequestBodyGate::chunked();
        assert_eq!(
            smuggle_trailer.consume(b"0\r\nContent-Length: 42\r\n\r\n"),
            Err("L7_INVALID_HTTP")
        );

        // 4) Non-ASCII UTF-8 HTTP request-target must never panic on byte slicing.
        let utf8_req = "GET /你好世界 HTTP/1.1\r\nHost: www.google.com\r\n\r\n";
        let mut cur = Cursor::new(utf8_req.as_bytes());
        let res = inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80);
        assert!(matches!(res, L7InspectResult::AllowedHttp { .. }));
    }

    #[test]
    fn l7_pass5_blocks_non_ows_control_bytes_and_reassembles_fragmented_tls() {
        // 1) Non-RFC-9110 OWS whitespace / control bytes (`\x0b`, `\x0c`, `\u{00a0}`, `\x7f`)
        //    in Host/header values MUST be rejected rather than trimmed as whitespace.
        for bad_req in [
            b"GET / HTTP/1.1\r\nHost: \x0bwww.google.com\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nHost: www.google.com\x0c\r\n\r\n".as_slice(),
            "GET / HTTP/1.1\r\nHost: \u{00a0}www.google.com\r\n\r\n".as_bytes(),
            b"GET / HTTP/1.1\r\nHost: www.google.com\r\nX-Test: ok\x7f\r\n\r\n".as_slice(),
        ] {
            let mut cur = Cursor::new(bad_req);
            assert_eq!(
                inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80),
                L7InspectResult::Blocked {
                    reason: "L7_INVALID_HTTP"
                }
            );
        }

        // 2) Incremental `TlsHelloAssembler` handles ClientHello split across 3 tiny TLS records.
        let host = b"www.google.com";
        let list_len = 3 + host.len();
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ext.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = Vec::new();
        hs.push(0x01);
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);

        // Fragment `hs` into 3 TLS records (12 bytes, 19 bytes, remainder)
        let mut fragmented = Vec::new();
        for chunk in [&hs[..12], &hs[12..31], &hs[31..]] {
            fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
            fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            fragmented.extend_from_slice(chunk);
        }
        let mut cur = Cursor::new(&fragmented[..]);
        assert!(matches!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpsOnly, "www.google.com", 443),
            L7InspectResult::AllowedHttps { ref sni, .. } if sni == "www.google.com"
        ));
    }

    #[test]
    fn l7_pass6_allows_underscore_host_and_bounds_header_read() {
        // 1) Underscore internal service hostname (allowed by DNS gateway) must pass HTTP Host check.
        let req = b"GET /health HTTP/1.1\r\nHost: my_service.internal\r\n\r\n";
        let mut cur = Cursor::new(&req[..]);
        assert!(matches!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "my_service.internal", 80),
            L7InspectResult::AllowedHttp { ref host, .. } if host == "my_service.internal"
        ));

        // 2) Overlong HTTP header exceeding MAX_HTTP_HEADER_BYTES must stop cleanly without reading unbounded bytes.
        let mut huge = b"GET / HTTP/1.1\r\nHost: www.google.com\r\nX-Pad: ".to_vec();
        huge.resize(MAX_HTTP_HEADER_BYTES + 8192, b'a');
        let mut cur = Cursor::new(&huge[..]);
        assert_eq!(
            inspect_stream_l7(&mut cur, AllowedL7::HttpOnly, "www.google.com", 80),
            L7InspectResult::Blocked {
                reason: "L7_INVALID_HTTP"
            }
        );
        assert!(
            cur.position() as usize <= MAX_HTTP_HEADER_BYTES,
            "plain HTTP inspection must never read past MAX_HTTP_HEADER_BYTES (read {})",
            cur.position()
        );
    }
}
