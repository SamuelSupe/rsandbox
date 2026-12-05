use rsandbox::config::{NetProtocol, NetRule, is_private_or_special_ip, parse_inline_cli_net_spec};
use rsandbox::runtime::net_gateway::allocate_synthetic_loopback_ip;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use tempfile::TempDir;

#[test]
fn test_synthetic_loopback_ip_allocator_bijective_no_collisions() {
    let mut seen = HashSet::new();
    for idx in 0..1_000 {
        let ip = allocate_synthetic_loopback_ip(idx).expect("valid synthetic ip");
        assert_eq!(ip.octets()[0], 127);
        assert_eq!(ip.octets()[1], 88);
        assert!(ip.octets()[3] >= 1 && ip.octets()[3] <= 254);
        assert!(seen.insert(ip), "duplicate synthetic IP at idx={idx}: {ip}");
    }
    assert_eq!(
        allocate_synthetic_loopback_ip(0),
        Some(Ipv4Addr::new(127, 88, 0, 1))
    );
    assert_eq!(
        allocate_synthetic_loopback_ip(253),
        Some(Ipv4Addr::new(127, 88, 0, 254))
    );
    assert_eq!(
        allocate_synthetic_loopback_ip(254),
        Some(Ipv4Addr::new(127, 88, 1, 1))
    );
    assert_eq!(allocate_synthetic_loopback_ip(254 * 254), None);
}

#[test]
fn test_net_rule_parsing_and_matching() {
    let exact = NetRule::parse("api.github.com:443").expect("parse exact domain");
    assert_eq!(exact.protocol, NetProtocol::HttpHttps);
    assert!(exact.matches_domain("api.github.com", 443));
    assert!(exact.matches_domain("API.GITHUB.COM.", 443));
    assert!(!exact.matches_domain("api.github.com", 80));
    assert!(!exact.matches_domain("sub.api.github.com", 443));

    // Bare domain defaults to Layer-7 HTTP + HTTPS on ports 80,443
    let google = NetRule::parse("www.google.com").expect("parse bare google domain");
    assert_eq!(google.protocol, NetProtocol::HttpHttps);
    assert!(google.allows_http());
    assert!(google.allows_https());
    assert!(!google.allows_raw_tcp());
    assert!(google.matches_domain("www.google.com", 80));
    assert!(google.matches_domain("www.google.com", 443));
    assert!(!google.matches_domain("www.google.com", 22));
    assert!(!google.matches_domain("mail.google.com", 443));

    // Strict scheme rules: https:// -> Https only on 443; http:// -> Http only on 80; tcp:// -> raw L4 TCP
    let https_only = NetRule::parse("https://www.google.com").expect("parse https rule");
    assert_eq!(https_only.protocol, NetProtocol::Https);
    assert!(https_only.allows_https());
    assert!(!https_only.allows_http());
    assert!(https_only.matches_domain("www.google.com", 443));
    assert!(!https_only.matches_domain("www.google.com", 80));

    let https_wild = NetRule::parse("https://*.google.com:8443/").expect("parse https wildcard");
    assert_eq!(https_wild.protocol, NetProtocol::Https);
    assert!(https_wild.matches_domain("www.google.com", 8443));
    assert!(!https_wild.matches_domain("www.google.com", 443));

    let http_only = NetRule::parse("http://www.google.com").expect("parse http rule");
    assert_eq!(http_only.protocol, NetProtocol::Http);
    assert!(http_only.allows_http());
    assert!(!http_only.allows_https());
    assert!(http_only.matches_domain("www.google.com", 80));
    assert!(!http_only.matches_domain("www.google.com", 443));

    let raw_tcp = NetRule::parse("tcp://db.internal:5432").expect("parse tcp rule");
    assert_eq!(raw_tcp.protocol, NetProtocol::Tcp);
    assert!(raw_tcp.allows_raw_tcp());
    assert!(raw_tcp.matches_domain("db.internal", 5432));

    let wildcard = NetRule::parse("*.alpinelinux.org:80,443").expect("parse wildcard");
    assert_eq!(wildcard.protocol, NetProtocol::HttpHttps);
    assert!(wildcard.matches_domain("dl-cdn.alpinelinux.org", 80));
    assert!(wildcard.matches_domain("uk.alpinelinux.org", 443));
    assert!(!wildcard.matches_domain("alpinelinux.org", 80));
    assert!(!wildcard.matches_domain("evilalpinelinux.org", 80));
    assert!(!wildcard.matches_domain("dl-cdn.alpinelinux.org", 8080));

    let cidr = NetRule::parse("10.20.0.0/16:8080").expect("parse cidr");
    assert_eq!(cidr.protocol, NetProtocol::Tcp);
    assert!(cidr.matches_ip("10.20.5.99".parse::<IpAddr>().unwrap(), 8080));
    assert!(!cidr.matches_ip("10.21.5.99".parse::<IpAddr>().unwrap(), 8080));
    assert!(!cidr.matches_ip("10.20.5.99".parse::<IpAddr>().unwrap(), 80));

    assert!(NetRule::parse("").is_err());
    assert!(NetRule::parse("bad*wild.com:443").is_err());
    assert!(NetRule::parse("example.com:0").is_err());
    assert!(NetRule::parse("https://www.google.com/search").is_err());
    assert!(NetRule::parse("https://1.2.3.4:443").is_err());
    assert!(NetRule::parse("tcp://db.internal").is_err());
    assert!(NetRule::parse("ftp://files.example.com").is_err());

    let (cli_p, rules) = parse_inline_cli_net_spec(
        "/usr/bin/curl=www.google.com;https://api.github.com;http://example.org:8080",
    )
    .expect("inline spec");
    assert_eq!(cli_p, "/usr/bin/curl");
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].protocol, NetProtocol::HttpHttps);
    assert_eq!(rules[1].protocol, NetProtocol::Https);
    assert_eq!(rules[2].protocol, NetProtocol::Http);
}

#[test]
fn test_ssrf_private_and_metadata_ip_classifier() {
    for blocked in [
        "127.0.0.1",
        "127.88.0.1",
        "10.0.0.1",
        "172.16.10.2",
        "192.168.1.50",
        "169.254.169.254", // Cloud metadata IMDS
        "100.64.0.5",      // CGNAT
        "::1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(
            is_private_or_special_ip(ip),
            "expected {blocked} to be classified as private/special"
        );
    }

    for public in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = public.parse().unwrap();
        assert!(
            !is_private_or_special_ip(ip),
            "expected {public} to be classified as global public"
        );
    }
}

#[test]
fn test_agent_safe_tool_schema_and_json_error_envelope() {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let home = TempDir::new().unwrap();

    // 1) Default `--agent-safe` tool schema must omit privileged policy commands
    let out = Command::new(bin)
        .args(["--json", "tool-schema", "--format", "openai"])
        .output()
        .expect("run tool-schema");
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["data"]["agent_safe"], true);
    let tool_names: Vec<&str> = val["data"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains(&"rsandbox_exec"));
    assert!(tool_names.contains(&"rsandbox_fs_write"));
    assert!(!tool_names.contains(&"rsandbox_admin_cli_bind_net"));

    // 2) `--include-admin` exposes host admin tools
    let out_admin = Command::new(bin)
        .args(["--json", "tool-schema", "--format", "mcp", "--include-admin"])
        .output()
        .expect("run mcp admin schema");
    assert!(out_admin.status.success());
    let val_admin: serde_json::Value = serde_json::from_slice(&out_admin.stdout).unwrap();
    let mcp_names: Vec<&str> = val_admin["data"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(mcp_names.contains(&"rsandbox_admin_cli_bind_net"));

    // 3) Inspecting nonexistent sandbox returns deterministic JSON error envelope
    let err_out = Command::new(bin)
        .arg("--home")
        .arg(home.path())
        .args(["--json", "inspect", "nonexistent-sbx"])
        .output()
        .expect("run inspect missing");
    assert!(!err_out.status.success());
    let err_json: serde_json::Value = serde_json::from_slice(&err_out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "SANDBOX_NOT_FOUND");
}
