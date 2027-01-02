//! Embedded & optional disk-backed static SPA router for the `rsandboxd` Control Plane Web UI (`/ui/*`).

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

mod embedded {
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/ui_assets.rs"));
}

const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; \
    frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

#[derive(Clone)]
struct UiState {
    disk_dir: Option<Arc<PathBuf>>,
}

pub fn is_embedded_bundle_built() -> bool {
    embedded::UI_BUNDLE_BUILT
}

pub fn build_ui_router(ui_dir: Option<PathBuf>) -> Router {
    let disk_dir = ui_dir.map(|p| Arc::new(std::fs::canonicalize(&p).unwrap_or(p)));
    Router::new()
        .route("/", get(|| async { Redirect::temporary("/ui/") }))
        .route("/ui", get(|| async { Redirect::permanent("/ui/") }))
        .route("/ui/", get(ui_index))
        .route("/ui/{*path}", get(ui_asset_or_spa))
        .with_state(UiState { disk_dir })
}

async fn ui_index(State(st): State<UiState>, headers: HeaderMap) -> Response {
    serve_ui_path(&st, "index.html", &headers).await
}

async fn ui_asset_or_spa(State(st): State<UiState>, AxumPath(raw): AxumPath<String>, headers: HeaderMap) -> Response {
    let Some(clean) = sanitize_ui_rel_path(&raw) else {
        return with_security_headers(StatusCode::BAD_REQUEST.into_response());
    };
    serve_ui_path(&st, if clean.is_empty() { "index.html" } else { &clean }, &headers).await
}

async fn serve_ui_path(st: &UiState, rel_path: &str, req_headers: &HeaderMap) -> Response {
    if let Some(ref root) = st.disk_dir {
        let (root, rel) = (Arc::clone(root), rel_path.to_string());
        return match tokio::task::spawn_blocking(move || read_disk_asset(&root, &rel)).await {
            Ok(Ok(Some((bytes, resolved)))) => {
                let etag = format!("\"{}\"", &hex::encode(Sha256::digest(&bytes))[..16]);
                build_asset_response(Bytes::from(bytes), guess_mime(&resolved), &etag, resolved.starts_with("assets/"), req_headers)
            }
            Ok(Ok(None)) => with_security_headers((StatusCode::NOT_FOUND, "not found").into_response()),
            _ => with_security_headers((StatusCode::INTERNAL_SERVER_ERROR, "failed reading UI asset").into_response()),
        };
    }
    if let Some(a) = find_embedded(rel_path) {
        return build_asset_response(Bytes::from_static(a.bytes), a.mime, a.etag, a.path.starts_with("assets/"), req_headers);
    }
    if has_asset_extension(rel_path) {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    }
    if let Some(idx) = find_embedded("index.html") {
        return build_asset_response(Bytes::from_static(idx.bytes), idx.mime, idx.etag, false, req_headers);
    }
    with_security_headers((StatusCode::NOT_FOUND, "UI index missing").into_response())
}

fn read_disk_asset(root: &Path, rel_path: &str) -> std::io::Result<Option<(Vec<u8>, String)>> {
    let canon_root = std::fs::canonicalize(root)?;
    let try_read = |rel: &str| -> std::io::Result<Option<(Vec<u8>, String)>> {
        if let Ok(canon) = std::fs::canonicalize(canon_root.join(rel))
            && canon.starts_with(&canon_root) && canon.is_file()
        {
            return Ok(Some((std::fs::read(&canon)?, rel.to_string())));
        }
        Ok(None)
    };
    if let Some(found) = try_read(rel_path)? { return Ok(Some(found)); }
    if has_asset_extension(rel_path) { return Ok(None); }
    try_read("index.html")
}

fn find_embedded(path: &str) -> Option<&'static embedded::EmbeddedAsset> {
    embedded::UI_ASSETS.binary_search_by_key(&path, |a| a.path).ok().map(|i| &embedded::UI_ASSETS[i])
}

fn sanitize_ui_rel_path(raw: &str) -> Option<String> {
    if raw.contains(['\0', '\\']) { return None; }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() { continue; }
        if seg == "." || seg == ".." { return None; }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

fn has_asset_extension(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    file_name.rsplit_once('.').is_some_and(|(_, ext)| matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs" | "css" | "map" | "json" | "svg" | "png" | "jpg" | "jpeg" | "webp" | "gif"
        | "ico" | "woff" | "woff2" | "ttf" | "eot" | "wasm" | "txt" | "xml" | "html" | "htm"
    ))
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    req_headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|raw| {
        raw.split(',').any(|tok| {
            let t = tok.trim();
            t == "*" || t == etag || t.strip_prefix("W/") == Some(etag)
        })
    })
}

fn build_asset_response(bytes: Bytes, mime: &'static str, etag: &str, immutable: bool, req_headers: &HeaderMap) -> Response {
    let cache_ctrl = if immutable { "public, max-age=31536000, immutable" } else { "no-cache" };
    let mut resp = if if_none_match_matches(req_headers, etag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut r = Response::new(Body::from(bytes));
        *r.status_mut() = StatusCode::OK;
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
        r
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(etag) { h.insert(header::ETAG, v); }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctrl));
    with_security_headers(resp)
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(UI_CSP));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(HeaderName::from_static("permissions-policy"), HeaderValue::from_static("camera=(), microphone=(), geolocation=()"));
    resp
}

fn guess_mime(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).as_deref().unwrap_or("") {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_rejects_traversal_and_backslashes() {
        assert_eq!(sanitize_ui_rel_path("assets/app.js").as_deref(), Some("assets/app.js"));
        assert_eq!(sanitize_ui_rel_path("/sandboxes/orch_1").as_deref(), Some("sandboxes/orch_1"));
        assert!(sanitize_ui_rel_path("../etc/passwd").is_none());
        assert!(sanitize_ui_rel_path("assets/../../secret").is_none());
        assert!(sanitize_ui_rel_path("assets\\app.js").is_none());
        assert!(sanitize_ui_rel_path("a\0b").is_none());
    }

    #[test]
    fn extension_distinguishes_assets_from_spa_routes() {
        assert!(has_asset_extension("assets/index-abc123.js"));
        assert!(has_asset_extension("favicon.svg"));
        assert!(!has_asset_extension("sandboxes/orch_deadbeef"));
        assert!(!has_asset_extension("profiles/python-3.12"));
    }

    #[test]
    fn mime_table_covers_every_known_asset_extension() {
        for ext in [
            "js", "mjs", "css", "map", "json", "svg", "png", "jpg", "jpeg", "webp", "gif",
            "ico", "woff", "woff2", "ttf", "eot", "wasm", "txt", "xml", "html", "htm",
        ] {
            let file = format!("assets/sample.{ext}");
            assert!(has_asset_extension(&file), "missing asset extension {ext}");
            assert_ne!(
                guess_mime(&file),
                "application/octet-stream",
                "extension {ext} should map to an explicit MIME type"
            );
        }
    }
}
