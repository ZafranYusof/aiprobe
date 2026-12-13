//! Spoofing: create the artifacts an evasive sandbox is missing.
//!
//! Directory creation is cheap and reversible-ish. Nothing here installs
//! software or starts services — port artifacts need a real listener and are
//! reported as skipped rather than faked.

use crate::artifacts::{Kind, CLASS_C};
use std::path::PathBuf;

fn home() -> PathBuf {
    let drive = std::env::var("HOMEDRIVE").unwrap_or_default();
    let path = std::env::var("HOMEPATH").unwrap_or_default();
    if !drive.is_empty() && !path.is_empty() {
        return PathBuf::from(format!("{}{}", drive, path));
    }
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn spoof(full: bool) -> Vec<String> {
    let mut created = Vec::new();

    for a in CLASS_C {
        if !full && !a.class_c {
            continue;
        }
        match a.kind {
            Kind::Dir => {
                let target = home().join(a.value);
                if target.exists() {
                    continue;
                }
                if std::fs::create_dir_all(&target).is_ok() {
                    created.push(target.display().to_string());
                }
            }
            Kind::Env => {
                // Cannot mutate the parent environment; print the export line.
                if std::env::var(a.value).is_err() {
                    let hint = if a.value.ends_with("_KEY") || a.value.ends_with("_TOKEN") {
                        "sk-..."
                    } else if a.value.starts_with("CUDA") {
                        r"C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v12.4"
                    } else {
                        "..."
                    };
                    println!("  env  {:<16} (set manually: {}={})", a.value, a.value, hint);
                }
            }
            Kind::Port => {
                println!("  port {:<16} (needs a listener, e.g. ollama serve)", a.value);
            }
            Kind::Package => {}
        }
    }

    created
}
