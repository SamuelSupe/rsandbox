use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ui_dist_dir = manifest_dir.join("../../ui/dist");
    println!("cargo:rerun-if-changed={}", ui_dist_dir.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_path = out_dir.join("ui_assets.rs");

    let mut files = Vec::new();
    if ui_dist_dir.join("index.html").is_file() {
        collect_files(&ui_dist_dir, &ui_dist_dir, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let mut f = fs::File::create(&out_path).expect("create ui_assets.rs");
    writeln!(f, "pub struct EmbeddedAsset {{").unwrap();
    writeln!(f, "    pub path: &'static str,").unwrap();
    writeln!(f, "    pub mime: &'static str,").unwrap();
    writeln!(f, "    pub etag: &'static str,").unwrap();
    writeln!(f, "    pub bytes: &'static [u8],").unwrap();
    writeln!(f, "}}").unwrap();
    writeln!(f).unwrap();

    if files.is_empty() {
        let fallback_html = concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<title>rsandboxd Control Plane</title>",
            "<style>body{font-family:system-ui,-apple-system,sans-serif;background:#0b0d12;color:#edf2f7;",
            "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}",
            ".card{max-width:560px;background:#12161f;border:1px solid #1f2633;border-radius:12px;padding:28px}",
            "code{background:#1a202c;padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:13px}",
            "h1{margin:0 0 12px;font-size:18px}p{margin:8px 0;color:#94a3b8;line-height:1.6;font-size:14px}</style>",
            "</head><body><div class=\"card\"><h1>rsandboxd Control Plane UI Assets Not Built</h1>",
            "<p>This binary was compiled without pre-built frontend assets under <code>ui/dist</code>.</p>",
            "<p>Build the UI bundle with <code>cd ui &amp;&amp; npm install &amp;&amp; npm run build</code> and rebuild <code>rsandboxd</code>, ",
            "or pass <code>--ui-dir &lt;path&gt;</code> at runtime.</p></div></body></html>"
        );
        let etag = compute_etag(fallback_html.as_bytes());
        writeln!(f, "pub const UI_BUNDLE_BUILT: bool = false;").unwrap();
        writeln!(f, "pub const UI_ASSETS: &[EmbeddedAsset] = &[").unwrap();
        writeln!(f, "    EmbeddedAsset {{").unwrap();
        writeln!(f, "        path: \"index.html\",").unwrap();
        writeln!(f, "        mime: \"text/html; charset=utf-8\",").unwrap();
        writeln!(f, "        etag: \"\\\"{etag}\\\"\",").unwrap();
        writeln!(f, "        bytes: {:?}.as_bytes(),", fallback_html).unwrap();
        writeln!(f, "    }},").unwrap();
        writeln!(f, "];").unwrap();
        return;
    }

    writeln!(f, "pub const UI_BUNDLE_BUILT: bool = true;").unwrap();
    writeln!(f, "pub const UI_ASSETS: &[EmbeddedAsset] = &[").unwrap();
    for (rel_path, full_path) in &files {
        println!("cargo:rerun-if-changed={}", full_path.display());
        let bytes = fs::read(full_path).expect("read ui asset");
        let etag = compute_etag(&bytes);
        let mime = guess_mime(rel_path);
        let rel_include = format!("/../../ui/dist/{rel_path}");
        writeln!(f, "    EmbeddedAsset {{").unwrap();
        writeln!(f, "        path: {rel_path:?},").unwrap();
        writeln!(f, "        mime: {mime:?},").unwrap();
        writeln!(f, "        etag: \"\\\"{etag}\\\"\",").unwrap();
        writeln!(
            f,
            "        bytes: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), {rel_include:?})),"
        )
        .unwrap();
        writeln!(f, "    }},").unwrap();
    }
    writeln!(f, "];").unwrap();
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("strip ui dist prefix")
                .to_string_lossy()
                .replace('\\', "/");
            if !rel.is_empty() && !rel.starts_with('.') {
                out.push((rel, path));
            }
        }
    }
}

fn guess_mime(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "eot" => "application/vnd.ms-fontobject",
        "wasm" => "application/wasm",
        "xml" => "application/xml; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Self-contained SHA-256 (FIPS 180-4) truncated to 16 hex chars for deterministic ETags
/// without adding any `[build-dependencies]`.
fn compute_etag(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    format!("{:08x}{:08x}", h[0], h[1])
}
