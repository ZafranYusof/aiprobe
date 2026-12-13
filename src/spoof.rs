//! Spoofing: create the artifacts an evasive sandbox is missing.
//!
//! Directories are created directly — cheap and reversible. Things a child
//! process cannot do for its parent (set an env var, bind a port, install a
//! package) are never faked. Concrete next steps get emitted instead: an
//! export list, a requirements file, a start script. Faking a port would pass
//! a scan while still failing any sample that actually connects.

use crate::artifacts::{Kind, CLASS_C, EXTRA_DIRS, EXTRA_ENVS, EXTRA_PORTS, PACKAGES};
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

/// Directories that look wrong when empty. A bare `.ollama` with no `models/`
/// subdirectory is not what a real install leaves behind, and `.cursor` with
/// nothing in it does not read as an editor with history.
const SEEDS: &[(&str, &[&str])] = &[
    (".ollama", &["models/blobs", "models/manifests"]),
    (".cursor", &["extensions", "User/workspaceStorage"]),
    (".cache/huggingface", &["hub", "transformers"]),
    (".jupyter", &["runtime", "nbconfig"]),
    (".conda", &["envs", "pkgs"]),
];

fn seed_dirs() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (root, kids) in SEEDS {
        let base = home().join(root);
        if !base.exists() {
            continue;
        }
        for kid in *kids {
            let target = base.join(kid);
            if !target.exists() {
                out.push((target.display().to_string(), format!("{}/{}", root, kid)));
            }
        }
    }
    out
}

fn env_hint(var: &str) -> &'static str {
    if var.ends_with("_TOKEN") {
        "hf_..."
    } else if var.ends_with("_KEY") || var.ends_with("_API_KEY") {
        "sk-..."
    } else if var.starts_with("CUDA") {
        r"C:\Program Files\NVIDIA GPU Computing Toolkit\CUDA\v12.4"
    } else {
        "..."
    }
}

pub struct Plan {
    pub created: Vec<String>,
    pub seeded: Vec<(String, String)>,
    pub requirements: Option<String>,
    pub script: Option<String>,
    pub exports: Vec<String>,
}

/// Build the plan without touching disk, so `--dry-run` is free.
pub fn plan(full: bool) -> Plan {
    let mut p = Plan {
        created: Vec::new(),
        seeded: Vec::new(),
        requirements: None,
        script: None,
        exports: Vec::new(),
    };

    let dirs: Vec<(&str, &str)> = if full {
        CLASS_C
            .iter()
            .filter(|a| matches!(a.kind, Kind::Dir))
            .map(|a| (a.value, a.tool))
            .chain(EXTRA_DIRS.iter().copied())
            .collect()
    } else {
        CLASS_C
            .iter()
            .filter(|a| matches!(a.kind, Kind::Dir))
            .map(|a| (a.value, a.tool))
            .collect()
    };
    for (value, _) in &dirs {
        let target = home().join(value);
        if !target.exists() {
            p.created.push(target.display().to_string());
        }
    }

    p.seeded = seed_dirs();

    let envs: Vec<&str> = if full {
        CLASS_C
            .iter()
            .filter(|a| matches!(a.kind, Kind::Env))
            .map(|a| a.value)
            .chain(EXTRA_ENVS.iter().map(|(v, _)| *v))
            .collect()
    } else {
        CLASS_C
            .iter()
            .filter(|a| matches!(a.kind, Kind::Env))
            .map(|a| a.value)
            .collect()
    };
    for var in envs {
        if std::env::var(var).is_err() {
            p.exports.push(format!("export {}={}", var, env_hint(var)));
        }
    }

    if full {
        let roots = crate::probe::package_roots_public();
        let installed: Vec<&str> = PACKAGES
            .iter()
            .filter(|(name, _)| crate::probe::probe_package(name, "", &roots).is_some())
            .map(|(n, _)| *n)
            .collect();
        let missing: Vec<&str> = PACKAGES
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !installed.contains(n))
            .collect();
        if !missing.is_empty() {
            p.requirements = Some(missing.join("\n"));
        }

        let mut lines = vec![
            "#!/bin/sh".to_string(),
            "# Start the listeners the spoofed surface claims to have.".to_string(),
            "# Nothing is installed for you; fill in per service.".to_string(),
        ];
        let ports: Vec<&str> = CLASS_C
            .iter()
            .filter(|a| matches!(a.kind, Kind::Port))
            .map(|a| a.value)
            .chain(EXTRA_PORTS.iter().map(|(v, _)| *v))
            .collect();
        for port in ports {
            match port {
                "11434" => lines.push("ollama serve &".into()),
                "8888" => lines.push("jupyter lab --port 8888 &".into()),
                other => lines.push(format!("# listener on :{}", other)),
            }
        }
        p.script = Some(lines.join("\n"));
    }

    p
}

/// Apply a plan. Report files land in the CWD, never in $HOME.
pub fn apply(p: &Plan, write_files: bool) -> std::io::Result<()> {
    let mut made = 0;
    for target in &p.created {
        if std::fs::create_dir_all(target).is_ok() {
            made += 1;
        }
    }
    println!("Created {} director(y/ies).", made);
    for t in &p.created {
        println!("  + {}", t);
    }

    if !p.seeded.is_empty() {
        let mut seeded = 0;
        for (target, rel) in &p.seeded {
            if std::fs::create_dir_all(target).is_ok() {
                seeded += 1;
            }
            let _ = rel;
        }
        println!("Seeded {} subdirector(y/ies) so the trees are not empty.", seeded);
    }

    if !p.exports.is_empty() {
        println!(
            "\n{} env var(s) — a child cannot set its parent, so export these:",
            p.exports.len()
        );
        for e in &p.exports {
            println!("  {}", e);
        }
        if write_files {
            std::fs::write("aiprobe-env.sh", p.exports.join("\n") + "\n")?;
            println!("  written to ./aiprobe-env.sh");
        }
    }

    if let Some(req) = &p.requirements {
        if write_files {
            std::fs::write("aiprobe-requirements.txt", format!("{}\n", req))?;
            println!(
                "\n{} python package(s) missing — install with:",
                req.lines().count()
            );
            println!("  pip install -r aiprobe-requirements.txt");
        }
    }

    if let Some(script) = &p.script {
        if write_files {
            std::fs::write("aiprobe-services.sh", format!("{}\n", script))?;
            println!("\nPort artifacts need real listeners:");
            println!("  sh aiprobe-services.sh");
        }
    }

    Ok(())
}
