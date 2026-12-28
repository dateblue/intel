//! Use the configured dashboard if complete. Portable installations and the
//! Android service can use the identical, compressed copy inside the binary.
use axum::{
    Router,
    body::Body,
    extract::Path as UrlPath,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

include!(concat!(env!("OUT_DIR"), "/sb_ui_data.rs"));

fn content_type(name: &str) -> Option<&'static str> {
    Some(match name.rsplit('.').next()? {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript",
        "webmanifest" => "application/manifest+json",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "LICENSE" => "text/plain",
        _ => return None,
    })
}

fn regular(path: &Path, directory: bool) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    !meta.is_symlink()
        && if directory {
            meta.is_dir()
        } else {
            meta.is_file()
        }
}

// Accept only web assets in the dashboard tree. Never serve the JSON, a log,
// a key, a symlink or a Windows alternate data stream from the public UI.
fn web_path(root: &Path, name: &str) -> Option<PathBuf> {
    if name.len() > 512
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(&c))
    {
        return None;
    }
    let mut path = root.to_path_buf();
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() || part.starts_with('.') || part.ends_with('.') {
            return None;
        }
        path.push(part);
        if !regular(&path, parts.peek().is_some()) {
            return None;
        }
    }
    Some(path)
}

fn external(cwd: &str, dir: &str) -> Option<PathBuf> {
    if cfg!(target_os = "android") {
        return None;
    }
    let home = Path::new(cwd);
    let path = if let Some(sub) = dir.strip_prefix("../") {
        if !matches!(sub, "ui" | "yacd") {
            return None;
        }
        home.parent()?.join(sub)
    } else {
        home.join(dir)
    };
    if !regular(&path, true) {
        return None;
    }
    let path = path.canonicalize().ok()?;
    let index = web_path(&path, "index.html")?;
    if index.metadata().ok()?.len() > 2 * 1024 * 1024 {
        return None;
    }
    let html = std::fs::read_to_string(index).ok()?;
    if html.trim().is_empty() {
        return None;
    }
    // A partial copy with only index.html would leave the browser blank.
    for field in html.split(['"', '\'']) {
        let name = field.trim_start_matches("./");
        if name.starts_with("assets/") {
            let local = name.split(['?', '#']).next()?;
            web_path(&path, local)?;
        }
    }
    Some(path)
}

pub(super) fn mount(router: Router, cwd: &str, dir: &str) -> Router {
    let root = external(cwd, dir);
    if let Some(path) = &root {
        tracing::info!("serving external UI from {}", path.display());
    } else {
        tracing::info!("serving bundled Yacd at /ui/");
    }
    let root = root.map(std::sync::Arc::new);
    let assets = root.clone();
    router
        .route("/ui", get(|| async { Redirect::to("/ui/") }))
        .route(
            "/ui/",
            get(move |h: HeaderMap| async move { serve(root.as_deref(), "index.html", &h).await }),
        )
        .route(
            "/ui/{*path}",
            get(
                move |UrlPath(name): UrlPath<String>, h: HeaderMap| async move {
                    serve(assets.as_deref(), &name, &h).await
                },
            ),
        )
}

async fn serve(root: Option<&PathBuf>, name: &str, h: &HeaderMap) -> Response {
    let Some(mime) = content_type(name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    let body = if let Some(root) = root.filter(|_| name != "sb-transport.js") {
        let file = root.clone();
        let rel = name.to_owned();
        let Ok(Some(data)) = tokio::task::spawn_blocking(move || {
            let path = web_path(&file, &rel)?;
            let f = std::fs::File::open(path).ok()?;
            let mut buf = Vec::new();
            let max = 8 * 1024 * 1024;
            f.take(max + 1).read_to_end(&mut buf).ok()?;
            (buf.len() <= max as usize).then_some(buf)
        })
        .await
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        // A previously unpacked stock Yacd directory should also expose
        // the built-in pane. Never rewrite arbitrary third-party dashboards.
        if name == "index.html"
            && let Ok(html) = std::str::from_utf8(&data)
            && html.contains("assets/index.171f553a.js")
            && !html.contains("sb-transport.js")
        {
            Body::from(html.replacen(
                "</body>",
                r#"<script defer src="./sb-transport.js"></script></body>"#,
                1,
            ))
        } else if name == "sw.js"
            && std::str::from_utf8(&data).is_ok_and(|s| {
                s.contains(r#""9dd8ab0bc2fc2755808bb2b17df93ead","url":"index.html""#)
            })
        {
            Body::from(&include_bytes!("../../../../../yacd/sw.js")[..])
        } else {
            Body::from(data)
        }
    } else {
        let Some((compressed, n)) = embedded(name) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        response = response.header(header::VARY, "Accept-Encoding");
        let gzip = h
            .get(header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.split(',').any(|c| c.trim().eq_ignore_ascii_case("gzip")));
        if gzip {
            response = response.header(header::CONTENT_ENCODING, "gzip");
            Body::from(compressed)
        } else {
            let mut data = Vec::with_capacity(n);
            if flate2::read::GzDecoder::new(compressed)
                .read_to_end(&mut data)
                .is_err()
            {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            Body::from(data)
        }
    };
    response.body(body).unwrap()
}
