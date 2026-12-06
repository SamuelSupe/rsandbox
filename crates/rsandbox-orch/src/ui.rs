//! Embedded & optional disk-backed static SPA router for the `rsandboxd` Control Plane Web UI (`/ui/*`).

use axum::Router;
use axum::body::Body;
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
    /// Optional runtime directory override (`--ui-dir`), canonicalized once if available.
    disk_dir: Option<Arc<PathBuf>>,
}

/// Returns whether the compiled binary includes a built frontend bundle (`ui/dist`).
pub fn is_embedded_bundle_built() -> bool {
    embedded::UI_BUNDLE_BUILT
}

pub fn build_ui_router(ui_dir: Option<PathBuf>) -> Router {
    let disk_dir = ui_dir.map(|p| Arc::new(std::fs::canonicalize(&p).unwrap_or(p)));
    let state = UiState { disk_dir };
    Router::new()
        .route("/", get(ui_root_redirect))
        .route("/ui", get(ui_slash_redirect))
        .route("/ui/", get(ui_index))
        .route("/ui/{*path}", get(ui_asset_or_spa))
        .with_state(state)
}

async fn ui_root_redirect() -> impl IntoResponse {
    Redirect::temporary("/ui/")
}

async fn ui_slash_redirect() -> impl IntoResponse {
    Redirect::permanent("/ui/")
}

async fn ui_index(State(st): State<UiState>, headers: HeaderMap) -> Response {
    serve_ui_path(&st, "index.html", &headers).await
}

async fn ui_asset_or_spa(
    State(st): State<UiState>,
    AxumPath(raw_path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(clean) = sanitize_ui_rel_path(&raw_path) else {
        return with_security_headers(StatusCode::BAD_REQUEST.into_response());
    };
    if clean.is_empty() {
        return serve_ui_path(&st, "index.html", &headers).await;
    }
    serve_ui_path(&st, &clean, &headers).await
}

async fn serve_ui_path(st: &UiState, rel_path: &str, req_headers: &HeaderMap) -> Response {
    if let Some(ref root) = st.disk_dir {
        return serve_from_disk(Arc::clone(root), rel_path, req_headers).await;
    }
    serve_from_embedded(rel_path, req_headers)
}

fn serve_from_embedded(rel_path: &str, req_headers: &HeaderMap) -> Response {
    if let Some(asset) = find_embedded(rel_path) {
        let immutable = is_immutable_asset(asset.path);
        return build_asset_response(asset.bytes, asset.mime, asset.etag, immutable, req_headers);
    }
    // Missing static file with an explicit extension should 404 rather than returning HTML as JS/CSS.
    if has_asset_extension(rel_path) {
        return with_security_headers((StatusCode::NOT_FOUND, "not found").into_response());
    }
    if let Some(index) = find_embedded("index.html") {
        return build_asset_response(index.bytes, index.mime, index.etag, false, req_headers);
    }
    with_security_headers((StatusCode::NOT_FOUND, "UI index missing").into_response())
}

async fn serve_from_disk(root: Arc<PathBuf>, rel_path: &str, req_headers: &HeaderMap) -> Response {
    let rel_owned = rel_path.to_string();
    let lookup = tokio::task::spawn_blocking(move || read_disk_asset(&root, &rel_owned)).await;
    match lookup {
        Ok(Ok(Some((bytes, resolved_rel)))) => {
            let mime = guess_mime(&resolved_rel);
            let digest = hex::encode(Sha256::digest(&bytes));
            let etag = format!("\"{}\"", &digest[..16]);
            let immutable = is_immutable_asset(&resolved_rel);
            build_asset_response(&bytes, mime, &etag, immutable, req_headers)
        }
        Ok(Ok(None)) => {
            with_security_headers((StatusCode::NOT_FOUND, "not found").into_response())
        }
        _ => with_security_headers(
            (StatusCode::INTERNAL_SERVER_ERROR, "failed reading UI asset").into_response(),
        ),
    }
}

fn read_disk_asset(root: &Path, rel_path: &str) -> std::io::Result<Option<(Vec<u8>, String)>> {
    let canon_root = std::fs::canonicalize(root)?;
    let candidate = canon_root.join(rel_path);
    if let Ok(canon) = std::fs::canonicalize(&candidate)
        && canon.starts_with(&canon_root)
        && canon.is_file()
    {
        return Ok(Some((std::fs::read(&canon)?, rel_path.to_string())));
    }
    if has_asset_extension(rel_path) {
        return Ok(None);
    }
    let index_candidate = canon_root.join("index.html");
    if let Ok(canon) = std::fs::canonicalize(&index_candidate)
        && canon.starts_with(&canon_root)
        && canon.is_file()
    {
        return Ok(Some((std::fs::read(&canon)?, "index.html".to_string())));
    }
    Ok(None)
}

fn find_embedded(path: &str) -> Option<&'static embedded::EmbeddedAsset> {
    embedded::UI_ASSETS
        .binary_search_by_key(&path, |a| a.path)
        .ok()
        .map(|idx| &embedded::UI_ASSETS[idx])
}

fn sanitize_ui_rel_path(raw: &str) -> Option<String> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

fn has_asset_extension(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "mjs"
            | "css"
            | "map"
            | "json"
            | "svg"
            | "png"
            | "jpg"
            | "jpeg"
            | "webp"
            | "gif"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "wasm"
            | "txt"
            | "xml"
            | "html"
            | "htm"
    )
}

fn is_immutable_asset(rel_path: &str) -> bool {
    rel_path.starts_with("assets/")
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    let Some(raw) = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|tok| {
        let t = tok.trim();
        t == "*" || t == etag || t.strip_prefix("W/") == Some(etag)
    })
}

fn build_asset_response(
    bytes: &[u8],
    mime: &'static str,
    etag: &str,
    immutable: bool,
    req_headers: &HeaderMap,
) -> Response {
    let cache_ctrl = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    if if_none_match_matches(req_headers, etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let headers = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(etag) {
            headers.insert(header::ETAG, v);
        }
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctrl));
        return with_security_headers(resp);
    }

    let mut resp = Response::new(Body::from(bytes.to_vec()));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    if let Ok(v) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctrl));
    with_security_headers(resp)
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    resp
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
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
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
}
