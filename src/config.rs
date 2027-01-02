use crate::error::{Result, SandboxError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccessMode { Ro, Rw }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMountSpec {
    pub host_source: PathBuf,
    pub target: String,
    pub mode: MountAccessMode,
    #[serde(default)] pub allow_exec: bool,
    #[serde(default)] pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub volume_id: Option<String>,
}

impl DataMountSpec {
    /// Parses `<host_source>:/data/<name>[:ro|rw[,exec][,enc=<vol_id>]]`.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(SandboxError::invalid_arg("mount specification cannot be empty"));
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if !(2..=3).contains(&parts.len()) {
            return Err(SandboxError::invalid_arg(format!("invalid --mount '{spec}': expected '<host_path>:/data/<name>[:ro|rw[,exec][,enc=<vol_id>]]'")));
        }
        let host_raw = parts[0].trim();
        if host_raw.is_empty() { return Err(SandboxError::invalid_arg(format!("missing host source path in --mount '{spec}'"))); }
        let target = validate_data_mount_target(parts[1])?;
        let (mut mode, mut allow_exec, mut encrypted, mut volume_id) = (MountAccessMode::Ro, false, false, None);

        if let Some(opts) = parts.get(2) {
            for t in opts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match t {
                    "ro" => mode = MountAccessMode::Ro,
                    "rw" => mode = MountAccessMode::Rw,
                    "exec" => allow_exec = true,
                    "noexec" => allow_exec = false,
                    _ if t.starts_with("enc=") => {
                        let vid = t.strip_prefix("enc=").unwrap_or("").trim();
                        if vid.is_empty() || !vid.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
                            return Err(SandboxError::invalid_arg(format!("invalid encrypted volume id '{vid}' in --mount '{spec}'")));
                        }
                        encrypted = true;
                        volume_id = Some(vid.to_string());
                    }
                    _ => return Err(SandboxError::invalid_arg(format!("unknown mount option '{t}' in --mount '{spec}'"))),
                }
            }
        }
        Ok(Self { host_source: PathBuf::from(host_raw), target, mode, allow_exec, encrypted, volume_id })
    }

    pub fn to_cli_arg(&self) -> String {
        let mut opts = vec![match self.mode { MountAccessMode::Ro => "ro".to_string(), MountAccessMode::Rw => "rw".to_string() }];
        if self.allow_exec { opts.push("exec".into()); }
        if self.encrypted {
            let vid = self.volume_id.clone().unwrap_or_else(|| {
                self.target.strip_prefix("/data/").unwrap_or(&self.target)
                    .chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).collect()
            });
            opts.push(format!("enc={vid}"));
        }
        format!("{}:{}:{}", self.host_source.display(), self.target, opts.join(","))
    }
}

pub fn validate_data_mount_target(raw: &str) -> Result<String> {
    let norm = normalize_sandbox_abs_path(raw)?;
    match norm.strip_prefix("/data/") {
        Some(rel) if !rel.is_empty() => Ok(norm),
        _ => Err(SandboxError::path_escape(format!("data mount target '{raw}' must be a subdirectory beneath '/data/'"))),
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum StorageDriverKind { #[default] Auto, Overlay, Vfs }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode { Auto, Manual, Off }

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy { #[default] Isolated, CliBound, Host }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetTargetMatcher {
    DomainExact { domain: String },
    DomainWildcard { suffix: String },
    IpCidr { addr: IpAddr, prefix_len: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortFilter { Any, List(Vec<u16>) }

impl PortFilter {
    pub fn allows(&self, port: u16) -> bool { match self { Self::Any => true, Self::List(ports) => ports.contains(&port) } }
    pub fn concrete_ports(&self) -> Vec<u16> { match self { Self::Any => vec![80, 443], Self::List(p) => p.clone() } }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProtocol { #[default] HttpHttps, Http, Https, Tcp }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetRule {
    pub raw: String,
    #[serde(default)] pub protocol: NetProtocol,
    pub target: NetTargetMatcher,
    pub ports: PortFilter,
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl NetRule {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() { return Err(SandboxError::net_rule("network rule cannot be empty")); }
        let (explicit_proto, rest_after_scheme) = if let Some((scheme, rest)) = trimmed.split_once("://") {
            let proto = match scheme.to_ascii_lowercase().as_str() {
                "http" => NetProtocol::Http,
                "https" => NetProtocol::Https,
                "http+https" | "web" => NetProtocol::HttpHttps,
                "tcp" => NetProtocol::Tcp,
                other => return Err(SandboxError::net_rule(format!("unsupported network rule scheme '{other}' in '{trimmed}' (supported: http, https, http+https, tcp)"))),
            };
            let cleaned = rest.strip_suffix('/').unwrap_or(rest);
            let is_tcp_cidr = proto == NetProtocol::Tcp && split_host_and_ports(cleaned).ok().is_some_and(|(h, _)| {
                h.split_once('/').is_some_and(|(ip, p)| ip.parse::<IpAddr>().is_ok() && p.parse::<u8>().is_ok())
            });
            if cleaned.contains(['?', '#']) || (cleaned.contains('/') && !is_tcp_cidr) {
                return Err(SandboxError::net_rule(format!("network rule '{trimmed}' cannot include URL path/query/fragment; specify scheme, domain, and optional port only")));
            }
            (Some(proto), cleaned)
        } else {
            (None, trimmed)
        };

        let (host_part, port_part) = split_host_and_ports(rest_after_scheme)?;
        let target = parse_target_matcher(host_part, trimmed)?;
        let protocol = explicit_proto.unwrap_or(match target { NetTargetMatcher::IpCidr { .. } => NetProtocol::Tcp, _ => NetProtocol::HttpHttps });
        if protocol == NetProtocol::Https && matches!(target, NetTargetMatcher::IpCidr { .. }) {
            return Err(SandboxError::net_rule(format!("HTTPS L7 rule '{trimmed}' requires a domain name for TLS SNI verification (use 'tcp://<ip>:<port>' for raw IP TLS)")));
        }
        let ports = match port_part {
            None => match protocol {
                NetProtocol::Http => PortFilter::List(vec![80]),
                NetProtocol::Https => PortFilter::List(vec![443]),
                NetProtocol::HttpHttps => PortFilter::List(vec![80, 443]),
                NetProtocol::Tcp if explicit_proto == Some(NetProtocol::Tcp) => {
                    return Err(SandboxError::net_rule(format!("raw tcp:// rule '{trimmed}' requires an explicit port (e.g. 'tcp://host:5432' or 'tcp://host:*')")));
                }
                NetProtocol::Tcp => PortFilter::List(vec![80, 443]),
            },
            Some("*") => PortFilter::Any,
            Some(csv) => {
                let mut parsed = Vec::new();
                for item in csv.split(',') {
                    let p: u16 = item.trim().parse().map_err(|_| SandboxError::net_rule(format!("invalid port '{item}' in rule '{trimmed}'")))?;
                    if p == 0 { return Err(SandboxError::net_rule(format!("port 0 is not allowed in rule '{trimmed}'"))); }
                    if !parsed.contains(&p) { parsed.push(p); }
                }
                if parsed.is_empty() { return Err(SandboxError::net_rule(format!("empty port list in rule '{trimmed}'"))); }
                PortFilter::List(parsed)
            }
        };
        Ok(Self { raw: trimmed.to_string(), protocol, target, ports })
    }

    pub fn allows_http(&self) -> bool { matches!(self.protocol, NetProtocol::Http | NetProtocol::HttpHttps) }
    pub fn allows_https(&self) -> bool { matches!(self.protocol, NetProtocol::Https | NetProtocol::HttpHttps) }
    pub fn allows_raw_tcp(&self) -> bool { self.protocol == NetProtocol::Tcp }

    pub fn matches_domain(&self, domain: &str, port: u16) -> bool {
        if !self.ports.allows(port) { return false; }
        let d = domain.strip_suffix('.').unwrap_or(domain).to_ascii_lowercase();
        if d.is_empty() || d.len() > 253 || d.ends_with('.') { return false; }
        match &self.target {
            NetTargetMatcher::DomainExact { domain: exact } => d == *exact,
            NetTargetMatcher::DomainWildcard { suffix } => d.strip_suffix(suffix.as_str())
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|sub| !sub.is_empty() && sub.split('.').all(is_valid_dns_label)),
            NetTargetMatcher::IpCidr { .. } => false,
        }
    }

    pub fn matches_ip(&self, ip: IpAddr, port: u16) -> bool {
        self.ports.allows(port) && matches!(&self.target, NetTargetMatcher::IpCidr { addr, prefix_len } if ip_in_cidr(ip, *addr, *prefix_len))
    }
}

impl fmt::Display for NetRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.raw) }
}

fn split_host_and_ports(s: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| SandboxError::net_rule(format!("unclosed IPv6 bracket in '{s}'")))?;
        let (ipv6, after) = (&rest[..end], &rest[end + 1..]);
        return match after {
            "" => Ok((ipv6, None)),
            a if a.starts_with(':') => Ok((ipv6, Some(&a[1..]))),
            _ => Err(SandboxError::net_rule(format!("unexpected suffix after IPv6 literal in '{s}'"))),
        };
    }
    Ok(if s.matches(':').count() == 1 { let (h, p) = s.split_once(':').unwrap(); (h, Some(p)) } else { (s, None) })
}

fn parse_target_matcher(host_part: &str, full_rule: &str) -> Result<NetTargetMatcher> {
    if host_part.is_empty() { return Err(SandboxError::net_rule(format!("missing host/IP in rule '{full_rule}'"))); }
    if let Some((ip_str, prefix_str)) = host_part.split_once('/') {
        let addr: IpAddr = ip_str.parse().map_err(|_| SandboxError::net_rule(format!("invalid CIDR IP '{ip_str}' in '{full_rule}'")))?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        let prefix_len: u8 = prefix_str.parse().map_err(|_| SandboxError::net_rule(format!("invalid CIDR prefix '{prefix_str}' in '{full_rule}'")))?;
        if prefix_len > max_prefix { return Err(SandboxError::net_rule(format!("CIDR prefix {prefix_len} exceeds {max_prefix} in '{full_rule}'"))); }
        return Ok(NetTargetMatcher::IpCidr { addr, prefix_len });
    }
    if let Ok(addr) = host_part.parse::<IpAddr>() {
        return Ok(NetTargetMatcher::IpCidr { addr, prefix_len: if addr.is_ipv4() { 32 } else { 128 } });
    }
    let lower = host_part.strip_suffix('.').unwrap_or(host_part).to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        validate_domain_name(suffix, full_rule)?;
        Ok(NetTargetMatcher::DomainWildcard { suffix: suffix.to_string() })
    } else {
        if lower.contains('*') { return Err(SandboxError::net_rule(format!("wildcard '*' is only supported as leading '*.domain' in '{full_rule}'"))); }
        validate_domain_name(&lower, full_rule)?;
        Ok(NetTargetMatcher::DomainExact { domain: lower })
    }
}

fn validate_domain_name(domain: &str, full_rule: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > 253 { return Err(SandboxError::net_rule(format!("invalid domain '{domain}' in '{full_rule}'"))); }
    for label in domain.split('.') {
        if !is_valid_dns_label(label) { return Err(SandboxError::net_rule(format!("invalid domain label '{label}' in '{full_rule}'"))); }
    }
    Ok(())
}

pub fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix_len <= 32 => {
            prefix_len == 0 || { let mask = u32::MAX.checked_shl(32 - prefix_len as u32).unwrap_or(0); (u32::from(a) & mask) == (u32::from(b) & mask) }
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix_len <= 128 => {
            prefix_len == 0 || { let mask = u128::MAX.checked_shl(128 - prefix_len as u32).unwrap_or(0); (u128::from(a) & mask) == (u128::from(b) & mask) }
        }
        _ => false,
    }
}

const SPECIAL_V4_CIDRS: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8), (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(192, 0, 0, 0), 24), (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15), (Ipv4Addr::new(240, 0, 0, 0), 4),
];
const SPECIAL_V6_CIDRS: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),       // 100::/64
    (Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 0), 32),  // Teredo 2001::/32
    (Ipv6Addr::new(0x2001, 0x0002, 0, 0, 0, 0, 0, 0), 48),  // Benchmarking 2001:2::/48
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),  // Documentation 2001:db8::/32
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),       // 6to4 2002::/16
    (Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48), // Local NAT64 64:ff9b:1::/48
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),        // ULA fc00::/7
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),       // Link-local fe80::/10
    (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),       // Deprecated site-local fec0::/10
];

pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_broadcast()
                || v4.is_multicast() || v4.is_unspecified() || v4.is_documentation()
                || SPECIAL_V4_CIDRS.iter().any(|&(net, p)| ip_in_cidr(ip, IpAddr::V4(net), p))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() { return is_private_or_special_ip(IpAddr::V4(mapped)); }
            let s = v6.segments();
            if s[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] || (s[0..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1)) {
                return is_private_or_special_ip(IpAddr::V4(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8)));
            }
            // RFC 2765 / RFC 6890 IPv4-translated prefix ::ffff:0:0:0/96 (unconditionally non-global)
            if s[0..6] == [0, 0, 0, 0, 0xffff, 0] { return true; }
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
                || SPECIAL_V6_CIDRS.iter().any(|&(net, p)| ip_in_cidr(ip, IpAddr::V6(net), p))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLimits { pub max_connections: usize, pub max_bytes: u64, pub connect_timeout_ms: u64, pub allow_private_ips: bool }

impl Default for NetworkLimits {
    fn default() -> Self { Self { max_connections: 16, max_bytes: 64 * 1024 * 1024, connect_timeout_ms: 5_000, allow_private_ips: false } }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliNetBinding {
    pub cli_path: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub verify_argv0: Option<String>,
    pub rules: Vec<NetRule>,
    #[serde(default)] pub limits: NetworkLimits,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum CgroupMode { #[default] Auto, Required, Off }

pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
pub const DEFAULT_PIDS_MAX: u64 = 256;
pub const MIN_MEMORY_LIMIT_BYTES: u64 = 1024 * 1024;
pub const MIN_CPU_PERIOD_US: u64 = 1_000;
pub const MAX_CPU_PERIOD_US: u64 = 1_000_000;
pub const MIN_CPU_QUOTA_US: u64 = 1_000;
pub const MIN_CPU_WEIGHT: u32 = 1;
pub const MAX_CPU_WEIGHT: u32 = 10_000;
pub const MIN_MAX_OPEN_FILES: u64 = 16;
pub const MIN_MAX_FILE_SIZE_BYTES: u64 = 4096;

const fn def_u64<const V: u64>() -> u64 { V }
const fn def_usize<const V: usize>() -> usize { V }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    #[serde(default = "def_u64::<30_000>")] pub timeout_ms: u64,
    #[serde(default = "def_usize::<1_048_576>")] pub max_output_bytes: usize,
    #[serde(default = "def_u64::<134_217_728>")] pub max_file_size_bytes: u64,
    #[serde(default = "def_u64::<512>")] pub max_open_files: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub memory_limit_bytes: Option<u64>,
    #[serde(default = "def_u64::<536_870_912>")] pub storage_quota_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub memory_high_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub memory_swap_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub address_space_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_quota_us: Option<u64>,
    #[serde(default = "def_u64::<DEFAULT_CPU_PERIOD_US>")] pub cpu_period_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_weight: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub pids_max: Option<u64>,
    #[serde(default)] pub cgroup_mode: CgroupMode,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000, max_output_bytes: 1024 * 1024, max_file_size_bytes: 128 * 1024 * 1024,
            max_open_files: 512, memory_limit_bytes: None, storage_quota_bytes: 512 * 1024 * 1024,
            memory_high_bytes: None, memory_swap_max_bytes: None, address_space_limit_bytes: None,
            cpu_quota_us: None, cpu_period_us: DEFAULT_CPU_PERIOD_US, cpu_weight: None,
            pids_max: Some(DEFAULT_PIDS_MAX), cgroup_mode: CgroupMode::Auto,
        }
    }
}

impl ResourceLimits {
    pub fn validate(&self) -> Result<()> {
        let check = |name: &str, val: u64, lo: u64, hi: u64| -> Result<()> {
            if !(lo..=hi).contains(&val) { return Err(SandboxError::invalid_arg(format!("{name} ({val}) must be within {lo}..={hi}"))); }
            Ok(())
        };
        check("cpu_period_us", self.cpu_period_us, MIN_CPU_PERIOD_US, MAX_CPU_PERIOD_US)?;
        if let Some(q) = self.cpu_quota_us { check("cpu_quota_us", q, MIN_CPU_QUOTA_US, self.cpu_period_us.saturating_mul(1024))?; }
        if let Some(w) = self.cpu_weight { check("cpu_weight", w as u64, MIN_CPU_WEIGHT as u64, MAX_CPU_WEIGHT as u64)?; }
        for (name, val) in [("memory_limit_bytes", self.memory_limit_bytes), ("memory_high_bytes", self.memory_high_bytes), ("address_space_limit_bytes", self.address_space_limit_bytes)] {
            if let Some(v) = val && v < MIN_MEMORY_LIMIT_BYTES {
                return Err(SandboxError::invalid_arg(format!("{name} ({v}) must be at least {MIN_MEMORY_LIMIT_BYTES} bytes (1 MiB)")));
            }
        }
        if let (Some(high), Some(max)) = (self.memory_high_bytes, self.memory_limit_bytes) && high > max {
            return Err(SandboxError::invalid_arg(format!("memory_high_bytes ({high}) cannot exceed memory_limit_bytes ({max})")));
        }
        if self.pids_max == Some(0) {
            return Err(SandboxError::invalid_arg("pids_max must be >= 1 (use None / --pids-max 0 for unlimited)"));
        }
        if self.max_open_files < MIN_MAX_OPEN_FILES {
            return Err(SandboxError::invalid_arg(format!(
                "max_open_files ({}) must be at least {MIN_MAX_OPEN_FILES}",
                self.max_open_files
            )));
        }
        if self.max_file_size_bytes < MIN_MAX_FILE_SIZE_BYTES {
            return Err(SandboxError::invalid_arg(format!(
                "max_file_size_bytes ({}) must be at least {MIN_MAX_FILE_SIZE_BYTES} bytes",
                self.max_file_size_bytes
            )));
        }
        Ok(())
    }

    pub fn required_controllers(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(3);
        if self.memory_limit_bytes.is_some() || self.memory_high_bytes.is_some() || self.memory_swap_max_bytes.is_some() { out.push("memory"); }
        if self.cpu_quota_us.is_some() || self.cpu_weight.is_some() { out.push("cpu"); }
        if self.pids_max.is_some() { out.push("pids"); }
        out
    }

    pub fn has_cgroup_limits(&self) -> bool { !self.required_controllers().is_empty() }
}

pub fn cpu_cores_to_quota_us(cores: f64, period_us: u64) -> Result<u64> {
    if !cores.is_finite() || cores <= 0.0 || cores > 1024.0 {
        return Err(SandboxError::invalid_arg(format!("cpu_cores ({cores}) must be a finite number in (0, 1024]")));
    }
    let raw = (cores * (period_us as f64)).round();
    if !raw.is_finite() || raw < MIN_CPU_QUOTA_US as f64 {
        return Err(SandboxError::invalid_arg(format!("cpu_cores ({cores}) yields quota below minimum {MIN_CPU_QUOTA_US}us for period {period_us}us")));
    }
    Ok(raw as u64)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResourceUsage {
    pub cgroup_enforced: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub controllers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_usage_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_throttled_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_nr_throttled: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub memory_peak_bytes: Option<u64>,
    #[serde(default)] pub oom_killed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub pids_peak: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub pids_rejected: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig { pub algorithm: String, pub wrapped_dek_b64: String, pub key_fingerprint: String }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub image_digest: Option<String>,
    pub created_at: DateTime<Utc>,
    pub writable_rootfs: bool,
    #[serde(default)] pub sync_rootfs_upper: bool,
    #[serde(default)] pub sync_sealed_bins: bool,
    pub storage_driver: StorageDriverKind,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub allow_cmds: Option<Vec<String>>,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default)] pub limits: ResourceLimits,
    #[serde(default)] pub network_policy: NetworkPolicy,
    #[serde(default)] pub cli_net_bindings: BTreeMap<String, CliNetBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub encryption: Option<EncryptionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub keychain_encryption: Option<EncryptionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub keychain_db: Option<String>,
}

impl SandboxConfig {
    pub fn keychain_storage_bytes(&self) -> u64 {
        self.keychain_db.as_ref().map_or(0, |s| (s.len() / 4 * 3).saturating_sub(s.bytes().rev().take_while(|b| *b == b'=').count()) as u64)
    }
}

pub fn validate_keychain_key(key: &str) -> Result<String> {
    if key != key.trim() { return Err(SandboxError::invalid_arg(format!("invalid keychain key '{key}': leading or trailing whitespace is not allowed"))); }
    if key.is_empty() || key.len() > 128 { return Err(SandboxError::invalid_arg("keychain key must be 1..=128 characters")); }
    if key.contains("..") || key.starts_with('/') || key.ends_with('/') {
        return Err(SandboxError::invalid_arg(format!("invalid keychain key '{key}': cannot contain '..' or leading/trailing '/'")));
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':')) {
        return Err(SandboxError::invalid_arg(format!("invalid keychain key '{key}': only ASCII alphanumeric and . _ - / : are allowed")));
    }
    Ok(key.to_string())
}

#[derive(Clone)]
pub struct S3Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]")
            .field("session_token", &self.session_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for S3Credentials {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
        if let Some(tok) = self.session_token.as_mut() { tok.zeroize(); }
    }
}

pub type S3CredentialsProvider = std::sync::Arc<dyn Fn() -> Result<S3Credentials> + Send + Sync>;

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
            .field("bucket", &self.bucket).field("prefix", &self.prefix).field("endpoint", &self.endpoint)
            .field("region", &self.region).field("access_key", &self.access_key)
            .field("secret_key", &"[REDACTED]").field("session_token", &self.session_token.as_ref().map(|_| "[REDACTED]"))
            .field("path_style", &self.path_style).finish()
    }
}

impl Drop for S3ConnectionConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
        if let Some(tok) = self.session_token.as_mut() { tok.zeroize(); }
    }
}

#[derive(Debug, Clone)]
pub enum ObjectStoreBackendConfig { LocalBucket { root: PathBuf, prefix: String }, S3(S3ConnectionConfig) }

#[derive(Debug, Clone)]
pub struct AppContext {
    pub home_dir: PathBuf,
    pub sync_mode: SyncMode,
    pub object_store_cfg: Option<ObjectStoreBackendConfig>,
    pub master_kek: Option<crate::crypto::Kek>,
}

impl AppContext {
    pub fn images_dir(&self) -> PathBuf { self.home_dir.join("images") }
    pub fn sandboxes_dir(&self) -> PathBuf { self.home_dir.join("sandboxes") }
    pub fn aliases_dir(&self) -> PathBuf { self.home_dir.join("aliases") }
}

pub fn default_home_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") && !xdg.trim().is_empty() { return PathBuf::from(xdg).join("rsandbox"); }
    if let Ok(home) = std::env::var("HOME") && !home.trim().is_empty() { return PathBuf::from(home).join(".local/share/rsandbox"); }
    PathBuf::from("/tmp/rsandbox")
}

pub fn normalize_sandbox_abs_path(p: &str) -> Result<String> {
    let trimmed = p.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::invalid_arg("sandbox path cannot be empty or contain NUL"));
    }
    let with_slash = if trimmed.starts_with('/') { trimmed.to_string() } else { format!("/{trimmed}") };
    let mut parts = Vec::new();
    for comp in Path::new(&with_slash).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| SandboxError::invalid_arg("sandbox path must be valid UTF-8"))?;
                if !s.is_empty() { parts.push(s); }
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SandboxError::path_escape(format!("parent directory '..' is forbidden in path '{p}'")));
            }
        }
    }
    Ok(if parts.is_empty() { "/".into() } else { format!("/{}", parts.join("/")) })
}

pub fn parse_inline_cli_net_spec(spec: &str) -> Result<(String, Vec<NetRule>)> {
    let (cli_raw, rules_raw) = spec.split_once('=').ok_or_else(|| SandboxError::net_rule(format!("invalid --bind-cli-net '{spec}': expected '<cli_path>=<rule1>[;<rule2>]'")))?;
    let cli_path = normalize_sandbox_abs_path(cli_raw)?;
    if cli_path == "/" { return Err(SandboxError::invalid_arg("CLI binary path cannot be '/'")); }
    let rules: Vec<NetRule> = rules_raw.split(';').filter(|s| !s.trim().is_empty()).map(NetRule::parse).collect::<Result<_>>()?;
    if rules.is_empty() { return Err(SandboxError::net_rule(format!("no network rules provided for '{cli_path}'"))); }
    Ok((cli_path, rules))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_data_mount_valid_and_rejects_escape() {
        let ro = DataMountSpec::parse("/srv/ds:/data/corpus").unwrap();
        assert_eq!((ro.target.as_str(), ro.mode, ro.allow_exec, ro.encrypted), ("/data/corpus", MountAccessMode::Ro, false, false));

        let rw_enc = DataMountSpec::parse("/tmp/vol:/data/out:rw,exec,enc=vol_1").unwrap();
        assert_eq!((rw_enc.target.as_str(), rw_enc.mode, rw_enc.allow_exec, rw_enc.encrypted, rw_enc.volume_id.as_deref()), ("/data/out", MountAccessMode::Rw, true, true, Some("vol_1")));
        assert_eq!(rw_enc.to_cli_arg(), "/tmp/vol:/data/out:rw,exec,enc=vol_1");

        for bad in ["/tmp/x:/etc/passwd:ro", "/tmp/x:/workspace/sub:rw", "/tmp/x:/data:ro", "/tmp/x:/data/../etc:ro", "/tmp/x:/data/ok:rw,enc=bad/id"] {
            assert!(DataMountSpec::parse(bad).is_err());
        }
    }

    #[test]
    fn ip_in_cidr_rejects_oversized_prefix_and_private_ip_covers_special_ranges() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(!ip_in_cidr(v4, v4, 33) && !ip_in_cidr(v4, v4, 255));
        assert!(ip_in_cidr(v4, IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0) && ip_in_cidr(v4, v4, 32));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(!ip_in_cidr(v6, v6, 129) && ip_in_cidr(v6, v6, 128));

        for special in ["100.64.0.1", "169.254.169.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001:0000::1"] {
            assert!(is_private_or_special_ip(special.parse().unwrap()));
        }
        assert!(!is_private_or_special_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_or_special_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn resource_limits_validation_cpu_cores_and_legacy_compat() {
        let def = ResourceLimits::default();
        assert_eq!((def.pids_max, def.cpu_period_us, def.cgroup_mode), (Some(DEFAULT_PIDS_MAX), DEFAULT_CPU_PERIOD_US, CgroupMode::Auto));
        assert!(def.validate().is_ok());
        assert_eq!(def.required_controllers(), vec!["pids"]);

        let legacy: ResourceLimits = serde_json::from_str(
            r#"{"timeout_ms":15000,"max_output_bytes":65536,"max_file_size_bytes":1048576,"max_open_files":128,"memory_limit_bytes":67108864,"storage_quota_bytes":134217728}"#,
        ).unwrap();
        assert_eq!((legacy.memory_limit_bytes, legacy.pids_max, legacy.cpu_period_us, legacy.cgroup_mode), (Some(67_108_864), None, DEFAULT_CPU_PERIOD_US, CgroupMode::Auto));
        assert!(legacy.validate().is_ok());
        assert_eq!(legacy.required_controllers(), vec!["memory"]);

        assert_eq!(cpu_cores_to_quota_us(0.5, 100_000).unwrap(), 50_000);
        assert_eq!(cpu_cores_to_quota_us(2.25, 100_000).unwrap(), 225_000);
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, 0.001] { assert!(cpu_cores_to_quota_us(bad, 100_000).is_err()); }

        for invalid in [
            ResourceLimits { cpu_period_us: 500, ..Default::default() },
            ResourceLimits { cpu_quota_us: Some(500), ..Default::default() },
            ResourceLimits { cpu_weight: Some(0), ..Default::default() },
            ResourceLimits { cpu_weight: Some(10_001), ..Default::default() },
            ResourceLimits { memory_limit_bytes: Some(512), ..Default::default() },
            ResourceLimits { memory_limit_bytes: Some(16 * 1024 * 1024), memory_high_bytes: Some(32 * 1024 * 1024), ..Default::default() },
            ResourceLimits { pids_max: Some(0), ..Default::default() },
            ResourceLimits { max_open_files: 0, ..Default::default() },
            ResourceLimits { max_open_files: 15, ..Default::default() },
            ResourceLimits { max_file_size_bytes: 0, ..Default::default() },
            ResourceLimits { max_file_size_bytes: 4095, ..Default::default() },
        ] {
            assert!(invalid.validate().is_err());
        }

        let full = ResourceLimits { memory_limit_bytes: Some(32 * 1024 * 1024), cpu_quota_us: Some(50_000), pids_max: Some(64), ..Default::default() };
        assert!(full.validate().is_ok());
        assert_eq!(full.required_controllers(), vec!["memory", "cpu", "pids"]);
    }
}
