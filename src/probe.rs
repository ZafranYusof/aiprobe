//! Artifact probing: filesystem, environment, and local TCP services.
//!
//! Every check is unprivileged. Nothing is written, nothing is executed.

use crate::artifacts::Artifact;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Hit {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub tool: String,
    pub class_c: bool,
    pub detail: Option<String>,
}

fn home() -> PathBuf {
    let drive = std::env::var("HOMEDRIVE").unwrap_or_default();
    let path = std::env::var("HOMEPATH").unwrap_or_default();
    if !drive.is_empty() && !path.is_empty() {
        let p = PathBuf::from(format!("{}{}", drive, path));
        if p.exists() {
            return p;
        }
    }
    std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(PathBuf::from))
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// Candidate roots for a relative directory artifact such as `.cache/huggingface`.
fn dir_candidates(value: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let h = home();
    out.push(h.join(value));
    // XDG-style cache locations on Linux/macOS.
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        out.push(PathBuf::from(xdg).join(value.trim_start_matches(".cache/")));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        out.push(PathBuf::from(&appdata).join(value));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        out.push(PathBuf::from(&local).join(value));
    }
    out
}

pub fn probe_dir(a: &Artifact) -> Option<Hit> {
    for cand in dir_candidates(a.value) {
        if cand.exists() {
            return Some(Hit {
                id: a.id.into(),
                kind: a.kind.as_str().into(),
                value: a.value.into(),
                tool: a.tool.into(),
                class_c: a.class_c,
                detail: Some(cand.display().to_string()),
            });
        }
    }
    None
}

pub fn probe_env(a: &Artifact) -> Option<Hit> {
    // Presence only. Contents are deliberately never read or printed, so the
    // probe is safe to run on a machine holding real API keys.
    match std::env::var(a.value) {
        Ok(v) => Some(Hit {
            id: a.id.into(),
            kind: a.kind.as_str().into(),
            value: a.value.into(),
            tool: a.tool.into(),
            class_c: a.class_c,
            detail: Some(format!("set, {} bytes", v.len())),
        }),
        Err(_) => None,
    }
}

pub fn probe_port(a: &Artifact, timeout: Duration) -> Option<Hit> {
    let port: u16 = a.value.parse().ok()?;
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().ok()?;
    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
        return Some(Hit {
            id: a.id.into(),
            kind: a.kind.as_str().into(),
            value: a.value.into(),
            tool: a.tool.into(),
            class_c: a.class_c,
            detail: Some(format!("listening on 127.0.0.1:{}", port)),
        });
    }
    None
}

/// Locate `site-packages` / `dist-packages` directories worth scanning.
fn package_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    let mut push_site = |base: PathBuf| {
        for layout in [
            base.join("Lib").join("site-packages"),
            base.join("lib").join("site-packages"),
        ] {
            if layout.is_dir() {
                roots.push(layout);
            }
        }
        // POSIX layout: lib/pythonX.Y/site-packages
        if let Ok(entries) = std::fs::read_dir(base.join("lib")) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.starts_with("python") {
                    let sp = p.join("site-packages");
                    if sp.is_dir() {
                        roots.push(sp);
                    }
                    let dp = p.join("dist-packages");
                    if dp.is_dir() {
                        roots.push(dp);
                    }
                }
            }
        }
    };

    if let Ok(v) = std::env::var("VIRTUAL_ENV") {
        push_site(PathBuf::from(v));
    }
    if let Ok(v) = std::env::var("CONDA_PREFIX") {
        push_site(PathBuf::from(v));
    }

    // Common interpreter install locations.
    for base in [
        home().join("AppData").join("Local").join("Programs").join("Python"),
        home().join("anaconda3"),
        home().join("miniconda3"),
        home().join("miniforge3"),
        PathBuf::from("C:/Python313"),
        PathBuf::from("C:/Python312"),
        PathBuf::from("C:/Python311"),
    ] {
        if base.is_dir() {
            push_site(base.clone());
            if let Ok(entries) = std::fs::read_dir(&base) {
                for e in entries.flatten() {
                    push_site(e.path());
                }
            }
        }
    }

    roots.sort();
    roots.dedup();
    roots
}

pub fn probe_package(name: &str, tool: &str, roots: &[PathBuf]) -> Option<Hit> {
    for root in roots {
        let exact = root.join(name);
        if exact.is_dir() {
            return Some(Hit {
                id: format!("pkg-{}", name),
                kind: "package".into(),
                value: name.into(),
                tool: tool.into(),
                class_c: false,
                detail: Some(exact.display().to_string()),
            });
        }
        // Match versioned dist-info / egg-info directories.
        let dashed = name.replace('_', "-");
        if let Ok(entries) = std::fs::read_dir(root) {
            for e in entries.flatten() {
                let fname = e.file_name().to_string_lossy().to_lowercase();
                if fname.starts_with(&format!("{}-", dashed)) && fname.contains("dist-info") {
                    return Some(Hit {
                        id: format!("pkg-{}", name),
                        kind: "package".into(),
                        value: name.into(),
                        tool: tool.into(),
                        class_c: false,
                        detail: Some(e.path().display().to_string()),
                    });
                }
            }
        }
    }
    None
}

pub fn package_roots_public() -> Vec<PathBuf> {
    package_roots()
}
