use crate::error::{ErrorCode, Result, SandboxError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccessMode {
    Ro,
    Rw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMountSpec {
    pub host_source: PathBuf,
    pub target: String,
    pub mode: MountAccessMode,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
}

impl DataMountSpec {
    /// Parses `<host_source>:/data/<name>[:ro|rw[,exec][,enc=<vol_id>]]`.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(SandboxError::invalid_arg("mount specification cannot be empty"));
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(SandboxError::invalid_arg(format!(
                "invalid --mount '{spec}': expected '<host_path>:/data/<name>[:ro|rw[,exec][,enc=<vol_id>]]'"
            )));
        }

        let host_raw = parts[0].trim();
        if host_raw.is_empty() {
            return Err(SandboxError::invalid_arg(format!(
                "missing host source path in --mount '{spec}'"
            )));
        }
        let target = validate_data_mount_target(parts[1])?;

        let mut mode = MountAccessMode::Ro;
        let mut allow_exec = false;
        let mut encrypted = false;
        let mut volume_id = None;

        if let Some(opts) = parts.get(2) {
            for tok in opts.split(',') {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                match t {
                    "ro" => mode = MountAccessMode::Ro,
                    "rw" => mode = MountAccessMode::Rw,
                    "exec" => allow_exec = true,
                    "noexec" => allow_exec = false,
                    _ if t.starts_with("enc=") => {
                        let vid = t.trim_start_matches("enc=").trim();
                        if vid.is_empty()
                            || !vid
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                        {
                            return Err(SandboxError::invalid_arg(format!(
                                "invalid encrypted volume id '{vid}' in --mount '{spec}'"
                            )));
                        }
                        encrypted = true;
                        volume_id = Some(vid.to_string());
                    }
                    _ => {
                        return Err(SandboxError::invalid_arg(format!(
                            "unknown mount option '{t}' in --mount '{spec}'"
                        )));
                    }
                }
            }
        }

        Ok(Self {
            host_source: PathBuf::from(host_raw),
            target,
            mode,
            allow_exec,
            encrypted,
            volume_id,
        })
    }

    /// Formats back to CLI `--mount` flag value.
    pub fn to_cli_arg(&self) -> String {
        let mut opts = vec![match self.mode {
            MountAccessMode::Ro => "ro".to_string(),
            MountAccessMode::Rw => "rw".to_string(),
        }];
        if self.allow_exec {
            opts.push("exec".to_string());
        }
        if self.encrypted {
            let derived: String;
            let vid = match self.volume_id.as_deref() {
                Some(v) => v,
                None => {
                    derived = self
                        .target
                        .trim_start_matches("/data/")
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    &derived
                }
            };
            opts.push(format!("enc={vid}"));
        }
        format!("{}:{}:{}", self.host_source.display(), self.target, opts.join(","))
    }
}

/// Validates that a data mount target is strictly confined beneath `/data/<subpath>`.
pub fn validate_data_mount_target(raw: &str) -> Result<String> {
    let norm = normalize_sandbox_abs_path(raw)?;
    if norm == "/data" || !norm.starts_with("/data/") {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("data mount target '{raw}' must be a subdirectory beneath '/data/'"),
        ));
    }
    let rel = norm.trim_start_matches("/data/");
    if rel.is_empty() {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("data mount target '{raw}' cannot be '/data' itself"),
        ));
    }
    Ok(norm)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum StorageDriverKind {
    #[default]
    Auto,
    Overlay,
    Vfs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    Auto,
    Manual,
    Off,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    #[default]
    Isolated,
    CliBound,
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetTargetMatcher {
    DomainExact { domain: String },
    DomainWildcard { suffix: String }, // stored lowercase without leading "*.", e.g. "alpinelinux.org"
    IpCidr { addr: IpAddr, prefix_len: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortFilter {
    Any,
    List(Vec<u16>),
}

impl PortFilter {
    pub fn allows(&self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::List(ports) => ports.contains(&port),
        }
    }

    pub fn concrete_ports(&self) -> Vec<u16> {
        match self {
            Self::Any => vec![80, 443],
            Self::List(p) => p.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProtocol {
    /// Layer-7 HTTP and/or HTTPS inspection (valid HTTP/1.x with matching `Host` OR valid TLS ClientHello with matching SNI).
    #[default]
    HttpHttps,
    /// Strictly Layer-7 plain HTTP only (blocks HTTPS/TLS and raw TCP).
    Http,
    /// Strictly Layer-7 HTTPS only (TLS ClientHello with verified SNI; blocks plain HTTP and raw TCP).
    Https,
    /// Raw Layer-4 TCP without L7 protocol inspection (explicit `tcp://...` or IP/CIDR default).
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetRule {
    pub raw: String,
    #[serde(default = "default_net_protocol_for_serde")]
    pub protocol: NetProtocol,
    pub target: NetTargetMatcher,
    pub ports: PortFilter,
}

fn default_net_protocol_for_serde() -> NetProtocol {
    NetProtocol::HttpHttps
}

impl NetRule {
    /// Parses CLI network whitelist rules, enforcing Layer-7 HTTP/HTTPS inspection by default for domains:
    /// - `www.google.com`            -> L7 HTTP + HTTPS on ports 80,443
    /// - `*.google.com`              -> L7 HTTP + HTTPS on ports 80,443
    /// - `https://www.google.com`    -> L7 HTTPS (TLS SNI) only on port 443
    /// - `https://*.google.com:8443` -> L7 HTTPS (TLS SNI) only on port 8443
    /// - `http://www.google.com`     -> L7 HTTP (Host header) only on port 80
    /// - `http://api.local:8080`     -> L7 HTTP (Host header) only on port 8080
    /// - `api.github.com:443`        -> L7 HTTP + HTTPS on port 443
    /// - `tcp://db.internal:5432`    -> Raw L4 TCP on port 5432
    /// - `10.20.0.0/16:8080`         -> Raw L4 TCP CIDR on port 8080
    /// - `[::1]:8080`                -> Raw L4 TCP IPv6 on port 8080
    /// - `example.com:*`             -> L7 HTTP + HTTPS on any port
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SandboxError::new(
                ErrorCode::NetRuleInvalid,
                "network rule cannot be empty",
            ));
        }

        let (explicit_proto, rest_after_scheme) = if let Some((scheme_raw, rest)) =
            trimmed.split_once("://")
        {
            let proto = match scheme_raw.to_ascii_lowercase().as_str() {
                "http" => NetProtocol::Http,
                "https" => NetProtocol::Https,
                "http+https" | "web" => NetProtocol::HttpHttps,
                "tcp" => NetProtocol::Tcp,
                other => {
                    return Err(SandboxError::new(
                        ErrorCode::NetRuleInvalid,
                        format!(
                            "unsupported network rule scheme '{other}' in '{trimmed}' (supported: http, https, http+https, tcp)"
                        ),
                    ));
                }
            };
            // Reject URL paths/queries (e.g. `https://www.google.com/search`), while tolerating
            // a bare trailing `/` or CIDR prefix in explicit `tcp://<ip>/<prefix>:<port>` rules.
            let cleaned = rest.strip_suffix('/').unwrap_or(rest);
            if cleaned.contains('?') || cleaned.contains('#') {
                return Err(SandboxError::new(
                    ErrorCode::NetRuleInvalid,
                    format!(
                        "network rule '{trimmed}' cannot include URL path/query/fragment; specify scheme, domain, and optional port only"
                    ),
                ));
            }
            if cleaned.contains('/') {
                let is_tcp_cidr = proto == NetProtocol::Tcp
                    && split_host_and_ports(cleaned).ok().is_some_and(|(h, _)| {
                        h.split_once('/')
                            .is_some_and(|(ip, p)| ip.parse::<IpAddr>().is_ok() && p.parse::<u8>().is_ok())
                    });
                if !is_tcp_cidr {
                    return Err(SandboxError::new(
                        ErrorCode::NetRuleInvalid,
                        format!(
                            "network rule '{trimmed}' cannot include URL path/query/fragment; specify scheme, domain, and optional port only"
                        ),
                    ));
                }
            }
            (Some(proto), cleaned)
        } else {
            (None, trimmed)
        };

        let (host_part, port_part) = split_host_and_ports(rest_after_scheme)?;
        let target = parse_target_matcher(host_part, trimmed)?;

        let protocol = match explicit_proto {
            Some(p) => p,
            None => match target {
                NetTargetMatcher::DomainExact { .. } | NetTargetMatcher::DomainWildcard { .. } => {
                    NetProtocol::HttpHttps
                }
                NetTargetMatcher::IpCidr { .. } => NetProtocol::Tcp,
            },
        };

        if protocol == NetProtocol::Https && matches!(target, NetTargetMatcher::IpCidr { .. }) {
            return Err(SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!(
                    "HTTPS L7 rule '{trimmed}' requires a domain name for TLS SNI verification (use 'tcp://<ip>:<port>' for raw IP TLS)"
                ),
            ));
        }

        let ports = match port_part {
            None => match protocol {
                NetProtocol::Http => PortFilter::List(vec![80]),
                NetProtocol::Https => PortFilter::List(vec![443]),
                NetProtocol::HttpHttps => PortFilter::List(vec![80, 443]),
                NetProtocol::Tcp => {
                    if explicit_proto == Some(NetProtocol::Tcp) {
                        return Err(SandboxError::new(
                            ErrorCode::NetRuleInvalid,
                            format!(
                                "raw tcp:// rule '{trimmed}' requires an explicit port (e.g. 'tcp://host:5432' or 'tcp://host:*')"
                            ),
                        ));
                    }
                    PortFilter::List(vec![80, 443])
                }
            },
            Some("*") => PortFilter::Any,
            Some(csv) => {
                let mut parsed = Vec::new();
                for item in csv.split(',') {
                    let p: u16 = item.trim().parse().map_err(|_| {
                        SandboxError::new(
                            ErrorCode::NetRuleInvalid,
                            format!("invalid port '{item}' in rule '{trimmed}'"),
                        )
                    })?;
                    if p == 0 {
                        return Err(SandboxError::new(
                            ErrorCode::NetRuleInvalid,
                            format!("port 0 is not allowed in rule '{trimmed}'"),
                        ));
                    }
                    if !parsed.contains(&p) {
                        parsed.push(p);
                    }
                }
                if parsed.is_empty() {
                    return Err(SandboxError::new(
                        ErrorCode::NetRuleInvalid,
                        format!("empty port list in rule '{trimmed}'"),
                    ));
                }
                PortFilter::List(parsed)
            }
        };

        Ok(Self {
            raw: trimmed.to_string(),
            protocol,
            target,
            ports,
        })
    }

    pub fn allows_http(&self) -> bool {
        matches!(self.protocol, NetProtocol::Http | NetProtocol::HttpHttps)
    }

    pub fn allows_https(&self) -> bool {
        matches!(self.protocol, NetProtocol::Https | NetProtocol::HttpHttps)
    }

    pub fn allows_raw_tcp(&self) -> bool {
        self.protocol == NetProtocol::Tcp
    }

    pub fn matches_domain(&self, domain: &str, port: u16) -> bool {
        if !self.ports.allows(port) {
            return false;
        }
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() || d.len() > 253 {
            return false;
        }
        match &self.target {
            NetTargetMatcher::DomainExact { domain: exact } => d == *exact,
            NetTargetMatcher::DomainWildcard { suffix } => {
                // Must be a strict valid DNS subdomain `sub.<suffix>`, preventing
                // `evilalpinelinux.org`, `..example.com`, or crafted chars like `evil?.example.com`.
                if let Some(prefix) = d.strip_suffix(suffix.as_str()) {
                    prefix.strip_suffix('.').is_some_and(|sub| {
                        !sub.is_empty()
                            && sub.split('.').all(|label| {
                                !label.is_empty()
                                    && label.len() <= 63
                                    && !label.starts_with('-')
                                    && !label.ends_with('-')
                                    && label
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                            })
                    })
                } else {
                    false
                }
            }
            NetTargetMatcher::IpCidr { .. } => false,
        }
    }

    pub fn matches_ip(&self, ip: IpAddr, port: u16) -> bool {
        if !self.ports.allows(port) {
            return false;
        }
        match &self.target {
            NetTargetMatcher::IpCidr { addr, prefix_len } => ip_in_cidr(ip, *addr, *prefix_len),
            _ => false,
        }
    }
}

impl fmt::Display for NetRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn split_host_and_ports(s: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| {
            SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("unclosed IPv6 bracket in '{s}'"),
            )
        })?;
        let ipv6_part = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((ipv6_part, None));
        }
        if let Some(ports) = after.strip_prefix(':') {
            return Ok((ipv6_part, Some(ports)));
        }
        return Err(SandboxError::new(
            ErrorCode::NetRuleInvalid,
            format!("unexpected suffix after IPv6 literal in '{s}'"),
        ));
    }

    // Non-bracketed: if there is at most one ':', split host:ports; if multiple ':', treat as bare IPv6
    let colon_count = s.chars().filter(|&c| c == ':').count();
    if colon_count == 0 {
        Ok((s, None))
    } else if colon_count == 1 {
        let idx = s.find(':').unwrap();
        Ok((&s[..idx], Some(&s[idx + 1..])))
    } else {
        Ok((s, None))
    }
}

fn parse_target_matcher(host_part: &str, full_rule: &str) -> Result<NetTargetMatcher> {
    if host_part.is_empty() {
        return Err(SandboxError::new(
            ErrorCode::NetRuleInvalid,
            format!("missing host/IP in rule '{full_rule}'"),
        ));
    }

    if let Some((ip_str, prefix_str)) = host_part.split_once('/') {
        let addr: IpAddr = ip_str.parse().map_err(|_| {
            SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("invalid CIDR IP '{ip_str}' in '{full_rule}'"),
            )
        })?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        let prefix_len: u8 = prefix_str.parse().map_err(|_| {
            SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("invalid CIDR prefix '{prefix_str}' in '{full_rule}'"),
            )
        })?;
        if prefix_len > max_prefix {
            return Err(SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("CIDR prefix {prefix_len} exceeds {max_prefix} in '{full_rule}'"),
            ));
        }
        return Ok(NetTargetMatcher::IpCidr { addr, prefix_len });
    }

    if let Ok(addr) = host_part.parse::<IpAddr>() {
        let prefix_len = if addr.is_ipv4() { 32 } else { 128 };
        return Ok(NetTargetMatcher::IpCidr { addr, prefix_len });
    }

    let lower = host_part.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        validate_domain_name(suffix, full_rule)?;
        Ok(NetTargetMatcher::DomainWildcard {
            suffix: suffix.to_string(),
        })
    } else {
        if lower.contains('*') {
            return Err(SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("wildcard '*' is only supported as leading '*.domain' in '{full_rule}'"),
            ));
        }
        validate_domain_name(&lower, full_rule)?;
        Ok(NetTargetMatcher::DomainExact { domain: lower })
    }
}

fn validate_domain_name(domain: &str, full_rule: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(SandboxError::new(
            ErrorCode::NetRuleInvalid,
            format!("invalid domain '{domain}' in '{full_rule}'"),
        ));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(SandboxError::new(
                ErrorCode::NetRuleInvalid,
                format!("invalid domain label '{label}' in '{full_rule}'"),
            ));
        }
    }
    Ok(())
}

pub fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - prefix_len as u32).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - prefix_len as u32).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Returns true if an IP is loopback, private RFC1918/ULA, link-local, cloud metadata (169.254.0.0/16),
/// CGNAT, NAT64/6to4/Teredo/IPv4-compatible, benchmarking, reserved, multicast, broadcast, or unspecified —
/// blocked by default for SSRF protection unless explicitly allowed.
pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local() // covers 169.254.169.254 cloud IMDS
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || oct[0] == 0 // 0.0.0.0/8 "this network"
                || ip_in_cidr(IpAddr::V4(v4), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10) // CGNAT 100.64.0.0/10
                || ip_in_cidr(IpAddr::V4(v4), IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0)), 24) // IETF protocol assignments
                || ip_in_cidr(IpAddr::V4(v4), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15) // Benchmarking 198.18.0.0/15
                || oct[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_special_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            // Well-known NAT64 prefix 64:ff9b::/96 embeds an IPv4 address in the low 32 bits
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_special_ip(IpAddr::V4(embedded));
            }
            // Deprecated IPv4-compatible ::/96 (besides :: and ::1)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_private_or_special_ip(IpAddr::V4(embedded));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ip_in_cidr(
                    IpAddr::V6(v6),
                    IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), // Unique Local fc00::/7
                    7,
                )
                || ip_in_cidr(
                    IpAddr::V6(v6),
                    IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), // Link-local fe80::/10
                    10,
                )
                || ip_in_cidr(
                    IpAddr::V6(v6),
                    IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0)), // Deprecated site-local fec0::/10
                    10,
                )
                || ip_in_cidr(
                    IpAddr::V6(v6),
                    IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0)), // Local-use NAT64 64:ff9b:1::/48
                    48,
                )
                || segs[0] == 0x2002 // 6to4 2002::/16 (can tunnel private IPv4)
                || (segs[0] == 0x2001 && segs[1] == 0x0000) // Teredo 2001::/32
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLimits {
    pub max_connections: usize,
    pub max_bytes: u64,
    pub connect_timeout_ms: u64,
    pub allow_private_ips: bool,
}

impl Default for NetworkLimits {
    fn default() -> Self {
        Self {
            max_connections: 16,
            max_bytes: 64 * 1024 * 1024, // 64 MiB default cap per exec
            connect_timeout_ms: 5_000,
            allow_private_ips: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliNetBinding {
    pub cli_path: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_argv0: Option<String>,
    pub rules: Vec<NetRule>,
    #[serde(default)]
    pub limits: NetworkLimits,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum CgroupMode {
    /// Use cgroups v2 when a writable delegated subtree is available; gracefully fall back otherwise.
    #[default]
    Auto,
    /// Fail closed (`ISOLATION_FAILED`) if cgroups v2 cannot enforce the configured controllers.
    Required,
    /// Disable cgroups v2 enforcement explicitly (rlimit fallback only).
    Off,
}

fn default_timeout_ms() -> u64 {
    30_000
}

fn default_max_output_bytes() -> usize {
    1024 * 1024
}

fn default_max_file_size_bytes() -> u64 {
    128 * 1024 * 1024
}

fn default_max_open_files() -> u64 {
    512
}

fn default_storage_quota_bytes() -> u64 {
    512 * 1024 * 1024
}

pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
pub const DEFAULT_PIDS_MAX: u64 = 256;
pub const MIN_MEMORY_LIMIT_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MIN_CPU_PERIOD_US: u64 = 1_000;
pub const MAX_CPU_PERIOD_US: u64 = 1_000_000;
pub const MIN_CPU_QUOTA_US: u64 = 1_000;
pub const MIN_CPU_WEIGHT: u32 = 1;
pub const MAX_CPU_WEIGHT: u32 = 10_000;

fn default_cpu_period_us() -> u64 {
    DEFAULT_CPU_PERIOD_US
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_max_file_size_bytes")]
    pub max_file_size_bytes: u64,
    #[serde(default = "default_max_open_files")]
    pub max_open_files: u64,
    /// Hard physical memory limit (`memory.max` under cgroups v2; falls back to `RLIMIT_AS` only
    /// when cgroups v2 memory controller is inactive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default = "default_storage_quota_bytes")]
    pub storage_quota_bytes: u64,

    /// Optional soft memory throttle threshold (`memory.high` in bytes; must be <= `memory_limit_bytes`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high_bytes: Option<u64>,
    /// Optional swap hard cap (`memory.swap.max` in bytes). Defaults to `0` (swap disabled) when
    /// `memory_limit_bytes` is active under cgroups v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_swap_max_bytes: Option<u64>,
    /// Optional explicit per-process virtual address space cap (`RLIMIT_AS`), decoupled from `memory_limit_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_space_limit_bytes: Option<u64>,

    /// CPU bandwidth quota in microseconds per `cpu_period_us` (`cpu.max`). Must be >= 1_000 when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_us: Option<u64>,
    /// CPU bandwidth period in microseconds (`1_000..=1_000_000`, default `100_000` = 100ms).
    #[serde(default = "default_cpu_period_us")]
    pub cpu_period_us: u64,
    /// Relative CPU scheduling weight (`cpu.weight`: `1..=10_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,

    /// Maximum concurrent tasks/threads across the entire sandbox process tree (`pids.max`, >= 1; None = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,

    /// cgroups v2 enforcement mode (`auto` | `required` | `off`).
    #[serde(default)]
    pub cgroup_mode: CgroupMode,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            timeout_ms: default_timeout_ms(),
            max_output_bytes: default_max_output_bytes(),
            max_file_size_bytes: default_max_file_size_bytes(),
            max_open_files: default_max_open_files(),
            memory_limit_bytes: None,
            storage_quota_bytes: default_storage_quota_bytes(),
            memory_high_bytes: None,
            memory_swap_max_bytes: None,
            address_space_limit_bytes: None,
            cpu_quota_us: None,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            cpu_weight: None,
            pids_max: Some(DEFAULT_PIDS_MAX),
            cgroup_mode: CgroupMode::Auto,
        }
    }
}

impl ResourceLimits {
    /// Validates all resource limits upfront so invalid values fail with `INVALID_ARGUMENT`
    /// before creating sandboxes or touching cgroupfs.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_CPU_PERIOD_US..=MAX_CPU_PERIOD_US).contains(&self.cpu_period_us) {
            return Err(SandboxError::invalid_arg(format!(
                "cpu_period_us ({}) must be within {}..={}",
                self.cpu_period_us, MIN_CPU_PERIOD_US, MAX_CPU_PERIOD_US
            )));
        }
        if let Some(quota) = self.cpu_quota_us {
            let max_quota = self.cpu_period_us.saturating_mul(1024);
            if quota < MIN_CPU_QUOTA_US || quota > max_quota {
                return Err(SandboxError::invalid_arg(format!(
                    "cpu_quota_us ({quota}) must be within {MIN_CPU_QUOTA_US}..={max_quota}"
                )));
            }
        }
        if let Some(weight) = self.cpu_weight
            && !(MIN_CPU_WEIGHT..=MAX_CPU_WEIGHT).contains(&weight)
        {
            return Err(SandboxError::invalid_arg(format!(
                "cpu_weight ({weight}) must be within {MIN_CPU_WEIGHT}..={MAX_CPU_WEIGHT}"
            )));
        }
        if let Some(mem) = self.memory_limit_bytes
            && mem < MIN_MEMORY_LIMIT_BYTES
        {
            return Err(SandboxError::invalid_arg(format!(
                "memory_limit_bytes ({mem}) must be at least {MIN_MEMORY_LIMIT_BYTES} bytes (1 MiB)"
            )));
        }
        if let Some(high) = self.memory_high_bytes {
            if high < MIN_MEMORY_LIMIT_BYTES {
                return Err(SandboxError::invalid_arg(format!(
                    "memory_high_bytes ({high}) must be at least {MIN_MEMORY_LIMIT_BYTES} bytes (1 MiB)"
                )));
            }
            if let Some(max) = self.memory_limit_bytes
                && high > max
            {
                return Err(SandboxError::invalid_arg(format!(
                    "memory_high_bytes ({high}) cannot exceed memory_limit_bytes ({max})"
                )));
            }
        }
        if let Some(as_bytes) = self.address_space_limit_bytes
            && as_bytes < MIN_MEMORY_LIMIT_BYTES
        {
            return Err(SandboxError::invalid_arg(format!(
                "address_space_limit_bytes ({as_bytes}) must be at least {MIN_MEMORY_LIMIT_BYTES} bytes (1 MiB)"
            )));
        }
        if let Some(pids) = self.pids_max
            && pids < 1
        {
            return Err(SandboxError::invalid_arg(
                "pids_max must be >= 1 (use None / --pids-max 0 for unlimited)",
            ));
        }
        Ok(())
    }

    /// Returns the cgroups v2 controllers needed to enforce the configured limits.
    pub fn required_controllers(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(3);
        if self.memory_limit_bytes.is_some()
            || self.memory_high_bytes.is_some()
            || self.memory_swap_max_bytes.is_some()
        {
            out.push("memory");
        }
        if self.cpu_quota_us.is_some() || self.cpu_weight.is_some() {
            out.push("cpu");
        }
        if self.pids_max.is_some() {
            out.push("pids");
        }
        out
    }

    /// Returns true if any cgroup-enforced resource limit is configured.
    pub fn has_cgroup_limits(&self) -> bool {
        !self.required_controllers().is_empty()
    }
}

/// Converts a human-friendly fractional CPU core count (e.g. `0.5`, `2.0`) to `cpu_quota_us`
/// for the given `cpu_period_us`.
pub fn cpu_cores_to_quota_us(cores: f64, period_us: u64) -> Result<u64> {
    if !cores.is_finite() || cores <= 0.0 || cores > 1024.0 {
        return Err(SandboxError::invalid_arg(format!(
            "cpu_cores ({cores}) must be a finite number in (0, 1024]"
        )));
    }
    let raw = (cores * (period_us as f64)).round();
    if !raw.is_finite() || raw < MIN_CPU_QUOTA_US as f64 {
        return Err(SandboxError::invalid_arg(format!(
            "cpu_cores ({cores}) yields quota below minimum {MIN_CPU_QUOTA_US}us for period {period_us}us"
        )));
    }
    Ok(raw as u64)
}

/// Per-execution Linux cgroups v2 enforcement status and resource telemetry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResourceUsage {
    pub cgroup_enforced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controllers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttled_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_nr_throttled: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_peak_bytes: Option<u64>,
    #[serde(default)]
    pub oom_killed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_peak: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_rejected: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    pub algorithm: String,
    pub wrapped_dek_b64: String,
    pub key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    pub created_at: DateTime<Utc>,
    pub writable_rootfs: bool,
    /// Opt-in flag to also sync OverlayFS rootfs `upper` layer to S3/Object Storage.
    /// Defaults to `false`: by default ONLY `/workspace` files and SQLite databases sync to S3.
    #[serde(default)]
    pub sync_rootfs_upper: bool,
    /// Opt-in flag to also sync `sealed_bins` executables to S3/Object Storage.
    /// Defaults to `false`: by default ONLY `/workspace` files and SQLite databases sync to S3.
    #[serde(default)]
    pub sync_sealed_bins: bool,
    pub storage_driver: StorageDriverKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cmds: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: ResourceLimits,
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    #[serde(default)]
    pub cli_net_bindings: BTreeMap<String, CliNetBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionConfig>,
    /// Dedicated wrapped DEK for field-level `AES-256-GCM` encryption of `__rsandbox_keychain`
    /// values on sandboxes that do not enable full-workspace `--encrypted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_encryption: Option<EncryptionConfig>,
    /// Private default keychain database. None denotes a legacy workspace-embedded table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_db: Option<String>,
}

impl SandboxConfig {
    pub fn keychain_storage_bytes(&self) -> u64 {
        self.keychain_db.as_ref().map_or(0, |s| {
            (s.len() / 4 * 3).saturating_sub(s.bytes().rev().take_while(|b| *b == b'=').count())
                as u64
        })
    }
}

/// Validates a keychain key name (e.g. `gitlab.password`, `aws/prod/secret_key`).
/// Rejects leading/trailing whitespace so callers can safely pass the validated key unchanged.
pub fn validate_keychain_key(key: &str) -> Result<String> {
    if key != key.trim() {
        return Err(SandboxError::invalid_arg(format!(
            "invalid keychain key '{key}': leading or trailing whitespace is not allowed"
        )));
    }
    if key.is_empty() || key.len() > 128 {
        return Err(SandboxError::invalid_arg(
            "keychain key must be 1..=128 characters",
        ));
    }
    if key.contains("..") || key.starts_with('/') || key.ends_with('/') {
        return Err(SandboxError::invalid_arg(format!(
            "invalid keychain key '{key}': cannot contain '..' or leading/trailing '/'"
        )));
    }
    if !key.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':')
    }) {
        return Err(SandboxError::invalid_arg(format!(
            "invalid keychain key '{key}': only ASCII alphanumeric and . _ - / : are allowed"
        )));
    }
    Ok(key.to_string())
}

#[derive(Clone)]
pub struct S3ConnectionConfig {
    pub bucket: String,
    pub prefix: String,
    pub endpoint: Option<String>,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    pub path_style: bool,
}

impl fmt::Debug for S3ConnectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ConnectionConfig")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("path_style", &self.path_style)
            .finish()
    }
}

impl Drop for S3ConnectionConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
        if let Some(tok) = self.session_token.as_mut() {
            tok.zeroize();
        }
    }
}

#[derive(Debug, Clone)]
pub enum ObjectStoreBackendConfig {
    LocalBucket { root: PathBuf, prefix: String },
    S3(S3ConnectionConfig),
}

#[derive(Debug, Clone)]
pub struct AppContext {
    pub home_dir: PathBuf,
    pub sync_mode: SyncMode,
    pub object_store_cfg: Option<ObjectStoreBackendConfig>,
    pub master_kek: Option<crate::crypto::Kek>,
}

impl AppContext {
    pub fn images_dir(&self) -> PathBuf {
        self.home_dir.join("images")
    }

    pub fn sandboxes_dir(&self) -> PathBuf {
        self.home_dir.join("sandboxes")
    }

    pub fn aliases_dir(&self) -> PathBuf {
        self.home_dir.join("aliases")
    }
}

pub fn default_home_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("rsandbox");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".local/share/rsandbox");
    }
    PathBuf::from("/tmp/rsandbox")
}

/// Normalizes a sandbox-internal absolute path (e.g. `/usr/bin/wget`) and rejects `..` or NUL.
pub fn normalize_sandbox_abs_path(p: &str) -> Result<String> {
    let trimmed = p.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::invalid_arg("sandbox path cannot be empty or contain NUL"));
    }
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let mut parts = Vec::new();
    for comp in Path::new(&with_slash).components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    SandboxError::invalid_arg("sandbox path must be valid UTF-8")
                })?;
                if s.is_empty() {
                    continue;
                }
                parts.push(s);
            }
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("parent directory '..' is forbidden in path '{p}'"),
                ));
            }
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Parses `--bind-cli-net "/usr/bin/wget=dl-cdn.alpinelinux.org:80,443;example.org:443"`
pub fn parse_inline_cli_net_spec(spec: &str) -> Result<(String, Vec<NetRule>)> {
    let (cli_raw, rules_raw) = spec.split_once('=').ok_or_else(|| {
        SandboxError::new(
            ErrorCode::NetRuleInvalid,
            format!("invalid --bind-cli-net '{spec}': expected '<cli_path>=<rule1>[;<rule2>]'"),
        )
    })?;
    let cli_path = normalize_sandbox_abs_path(cli_raw)?;
    if cli_path == "/" {
        return Err(SandboxError::invalid_arg("CLI binary path cannot be '/'"));
    }
    let mut rules = Vec::new();
    for piece in rules_raw.split(';') {
        if piece.trim().is_empty() {
            continue;
        }
        rules.push(NetRule::parse(piece)?);
    }
    if rules.is_empty() {
        return Err(SandboxError::new(
            ErrorCode::NetRuleInvalid,
            format!("no network rules provided for '{cli_path}'"),
        ));
    }
    Ok((cli_path, rules))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_data_mount_valid_and_rejects_escape() {
        let ro = DataMountSpec::parse("/srv/ds:/data/corpus").unwrap();
        assert_eq!(ro.target, "/data/corpus");
        assert_eq!(ro.mode, MountAccessMode::Ro);
        assert!(!ro.allow_exec);
        assert!(!ro.encrypted);

        let rw_enc = DataMountSpec::parse("/tmp/vol:/data/out:rw,exec,enc=vol_1").unwrap();
        assert_eq!(rw_enc.target, "/data/out");
        assert_eq!(rw_enc.mode, MountAccessMode::Rw);
        assert!(rw_enc.allow_exec);
        assert!(rw_enc.encrypted);
        assert_eq!(rw_enc.volume_id.as_deref(), Some("vol_1"));
        assert_eq!(rw_enc.to_cli_arg(), "/tmp/vol:/data/out:rw,exec,enc=vol_1");

        // Reject targets outside `/data/<name>` or path traversal
        assert!(DataMountSpec::parse("/tmp/x:/etc/passwd:ro").is_err());
        assert!(DataMountSpec::parse("/tmp/x:/workspace/sub:rw").is_err());
        assert!(DataMountSpec::parse("/tmp/x:/data:ro").is_err());
        assert!(DataMountSpec::parse("/tmp/x:/data/../etc:ro").is_err());
        assert!(DataMountSpec::parse("/tmp/x:/data/ok:rw,enc=bad/id").is_err());
    }

    #[test]
    fn ip_in_cidr_rejects_oversized_prefix_and_private_ip_covers_special_ranges() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(!ip_in_cidr(v4, v4, 33));
        assert!(!ip_in_cidr(v4, v4, 255));
        assert!(ip_in_cidr(v4, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0));
        assert!(ip_in_cidr(v4, v4, 32));

        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(!ip_in_cidr(v6, v6, 129));
        assert!(ip_in_cidr(v6, v6, 128));

        // CGNAT, NAT64-to-private, 6to4, and Teredo must be classified private/special
        assert!(is_private_or_special_ip("100.64.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("169.254.169.254".parse().unwrap()));
        assert!(is_private_or_special_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(is_private_or_special_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_private_or_special_ip("2001:0000::1".parse().unwrap()));
        assert!(!is_private_or_special_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_or_special_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn resource_limits_validation_cpu_cores_and_legacy_compat() {
        // 1) Default limits include safe pids_max=256 and pass validation.
        let def = ResourceLimits::default();
        assert_eq!(def.pids_max, Some(DEFAULT_PIDS_MAX));
        assert_eq!(def.cpu_period_us, DEFAULT_CPU_PERIOD_US);
        assert_eq!(def.cgroup_mode, CgroupMode::Auto);
        assert!(def.validate().is_ok());
        assert_eq!(def.required_controllers(), vec!["pids"]);

        // 2) Legacy SandboxConfig JSON (without new cgroup fields) deserializes seamlessly.
        let legacy: ResourceLimits = serde_json::from_str(
            r#"{
                "timeout_ms": 15000,
                "max_output_bytes": 65536,
                "max_file_size_bytes": 1048576,
                "max_open_files": 128,
                "memory_limit_bytes": 67108864,
                "storage_quota_bytes": 134217728
            }"#,
        )
        .unwrap();
        assert_eq!(legacy.memory_limit_bytes, Some(67_108_864));
        assert_eq!(legacy.pids_max, None);
        assert_eq!(legacy.cpu_period_us, DEFAULT_CPU_PERIOD_US);
        assert_eq!(legacy.cgroup_mode, CgroupMode::Auto);
        assert!(legacy.validate().is_ok());
        assert_eq!(legacy.required_controllers(), vec!["memory"]);

        // 3) cpu_cores_to_quota_us conversion & boundary checks.
        assert_eq!(cpu_cores_to_quota_us(0.5, 100_000).unwrap(), 50_000);
        assert_eq!(cpu_cores_to_quota_us(2.25, 100_000).unwrap(), 225_000);
        assert!(cpu_cores_to_quota_us(0.0, 100_000).is_err());
        assert!(cpu_cores_to_quota_us(-1.0, 100_000).is_err());
        assert!(cpu_cores_to_quota_us(f64::NAN, 100_000).is_err());
        assert!(cpu_cores_to_quota_us(f64::INFINITY, 100_000).is_err());
        assert!(cpu_cores_to_quota_us(0.001, 100_000).is_err()); // 100us < MIN_CPU_QUOTA_US

        // 4) Validation rejects invalid bounds.
        assert!(
            ResourceLimits {
                cpu_period_us: 500,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                cpu_quota_us: Some(500),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                cpu_weight: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                cpu_weight: Some(10_001),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                memory_limit_bytes: Some(512),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                memory_limit_bytes: Some(16 * 1024 * 1024),
                memory_high_bytes: Some(32 * 1024 * 1024),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                pids_max: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );

        // 5) Full controller set detection.
        let full = ResourceLimits {
            memory_limit_bytes: Some(32 * 1024 * 1024),
            cpu_quota_us: Some(50_000),
            pids_max: Some(64),
            ..Default::default()
        };
        assert!(full.validate().is_ok());
        assert_eq!(full.required_controllers(), vec!["memory", "cpu", "pids"]);
    }
}
