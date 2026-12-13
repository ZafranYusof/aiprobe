//! aiprobe — detect AI-environment artifacts that separate real AI-capable
//! hosts from malware-analysis sandboxes.
//!
//! Background: arXiv:2607.14434 (Jul 2026) measured 450 artifacts across 284
//! open-source AI projects. Twelve of them appear on every AI-capable host and
//! on none of seven commercial sandboxes. An unprivileged process can query all
//! of them in milliseconds with `PathFileExistsW` / `GetEnvironmentVariableW` /
//! `connect()`. This tool does exactly that, and can also spoof the surface.

mod artifacts;
mod manifest;
mod probe;
mod profiles;
mod report;
mod sample;
mod spoof;
mod trace;

use artifacts::{Artifact, Kind, CLASS_C, EXTRA_DIRS, EXTRA_ENVS, EXTRA_PORTS, PACKAGES};
use probe::Hit;
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// SIGPIPE is ignored by default in Rust, so a closed stdout turns into a
/// panic on the next `println!`. Restoring the default disposition on Unix puts
/// the process back in line with every other CLI tool.
#[cfg(unix)]
unsafe fn libc_signal_ignore_sigpipe() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    signal(SIGPIPE, SIG_DFL);
}

fn usage() {
    println!("aiprobe {VERSION}");
    println!("Detect AI-environment artifacts that expose malware-analysis sandboxes.\n");
    println!("USAGE:");
    println!("  aiprobe scan [--json] [--verbose]    Probe this host");
    println!("  aiprobe spoof [--full] [--dry-run]    Create Class C artifacts");
    println!("  aiprobe verify                       Scan, spoof, rescan, report delta");
    println!("  aiprobe baseline <file>              Save a scan as a comparison baseline");
    println!("  aiprobe report <file>                Diff against a baseline");
    println!("  aiprobe compare <base-a> <base-b>    Which of two hosts is worse");
    println!("  aiprobe rules                        Emit YARA candidates for probe patterns");
    println!("  aiprobe sample <binary>              Does this binary probe the AI surface?");
    println!("  aiprobe string '<cmdline>'           Same check on a shell/process command line");
    println!("  aiprobe profiles                     List fixture profiles");
    println!("  aiprobe check <profile>              Assert a profile (exit 1 on failure)");
    println!("  aiprobe trace <file> [<label>]       Record or plot a cumulative trace");
    println!("  aiprobe list                         Dump the artifact catalogue");
    println!("\nAll checks are unprivileged. Nothing is executed. Env var values are");
    println!("never read into output — only their presence and byte length.");
}

fn scan(verbose: bool) -> Vec<Hit> {
    let mut hits = Vec::new();
    let timeout = Duration::from_millis(120);
    let roots = probe::package_roots_public();

    for a in CLASS_C {
        let h = match a.kind {
            Kind::Dir => probe::probe_dir(a),
            Kind::Env => probe::probe_env(a),
            Kind::Port => probe::probe_port(a, timeout),
            Kind::Package => probe::probe_package(a.value, a.tool, &roots),
        };
        if let Some(h) = h {
            hits.push(h);
        }
    }

    if verbose {
        for (value, tool) in EXTRA_DIRS {
            let a = Artifact { id: "", kind: Kind::Dir, value, class_c: false, tool };
            let mut a = a;
            a.id = Box::leak(format!("dir-{}", value.replace(['.', '/'], "_")).into_boxed_str());
            let mut a = a;
            a.tool = Box::leak(tool.to_string().into_boxed_str());
            if let Some(h) = probe::probe_dir(&a) {
                hits.push(h);
            }
        }
        for (value, tool) in EXTRA_ENVS {
            let a = Artifact { id: "", kind: Kind::Env, value, class_c: false, tool };
            let mut a = a;
            a.id = Box::leak(format!("env-{}", value.to_lowercase()).into_boxed_str());
            let mut a = a;
            a.tool = Box::leak(tool.to_string().into_boxed_str());
            if let Some(h) = probe::probe_env(&a) {
                hits.push(h);
            }
        }
        for (value, tool) in EXTRA_PORTS {
            let a = Artifact { id: "", kind: Kind::Port, value, class_c: false, tool };
            let mut a = a;
            a.id = Box::leak(format!("port-{}", value).into_boxed_str());
            let mut a = a;
            a.tool = Box::leak(tool.to_string().into_boxed_str());
            if let Some(h) = probe::probe_port(&a, timeout) {
                hits.push(h);
            }
        }

        let roots = probe::package_roots_public();
        for (name, tool) in PACKAGES {
            if let Some(h) = probe::probe_package(name, tool, &roots) {
                hits.push(h);
            }
        }
    }

    hits
}

fn main() {
    // `aiprobe rules | head` closes the pipe early; without this the process
    // panics with "failed printing to stdout: Broken pipe".
    #[cfg(unix)]
    unsafe {
        libc_signal_ignore_sigpipe();
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("scan");
    let flag = |f: &str| args.iter().any(|a| a == f);
    let verbose = flag("--verbose") || flag("-v");

    match cmd {
        "scan" => {
            let hits = scan(verbose);
            if flag("--json") {
                report::print_json(&hits, verbose);
            } else {
                report::print_text(&hits, verbose);
            }
        }
        "spoof" => {
            let full = flag("--full");
            let dry = flag("--dry-run");
            let p = spoof::plan(full);
            if dry {
                println!("Dry run — nothing written.\n");
                if p.created.is_empty() {
                    println!("All directory artifacts already present.");
                } else {
                    println!("Would create {} directories:", p.created.len());
                    for c in &p.created {
                        println!("  + {}", c);
                    }
                }
                for e in &p.exports {
                    println!("  {}", e);
                }
                if let Some(req) = &p.requirements {
                    println!("\nWould write {} python packages to aiprobe-requirements.txt", req.lines().count());
                }
                if p.script.is_some() {
                    println!("Would write aiprobe-services.sh for port artifacts");
                }
                if !p.seeded.is_empty() {
                    println!("Would seed {} empty tree(s)", p.seeded.len());
                }
            } else if let Err(e) = spoof::apply(&p, true) {
                eprintln!("write failed: {}", e);
                std::process::exit(1);
            }
        }
        "verify" => {
            let before = scan(false);
            println!("Before spoof: {}/{} Class C", before.len(), CLASS_C.len());
            let p = spoof::plan(false);
            let _ = spoof::apply(&p, false);
            let after = scan(false);
            println!("After spoof:  {}/{} Class C  (+{})",
                     after.len(), CLASS_C.len(), after.len() - before.len());
            let score = (after.len() as f64 / CLASS_C.len() as f64) * 100.0;
            println!("AIprint score: {:.1}%", score);
        }
        "list" => {
            println!("Class C artifacts (host-exclusive, {} total):", CLASS_C.len());
            for a in CLASS_C {
                println!("  {:<18} {:<8} {:<26} {}", a.id, a.kind.as_str(), a.value, a.tool);
            }
            println!("\nExtended surface: {} dirs, {} env vars, {} ports, {} packages",
                     EXTRA_DIRS.len(), EXTRA_ENVS.len(), EXTRA_PORTS.len(), PACKAGES.len());
        }
        "baseline" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: aiprobe baseline <file>");
                std::process::exit(2);
            };
            let hits = scan(true);
            if let Err(e) = report::save_baseline(path, &hits) {
                eprintln!("cannot write {}: {}", path, e);
                std::process::exit(1);
            }
            println!("Baseline written to {} ({} artifacts present)", path, hits.len());
        }
        "report" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: aiprobe report <baseline-file>");
                std::process::exit(2);
            };
            let base = match report::load_baseline(path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read {}: {}", path, e);
                    std::process::exit(1);
                }
            };
            let now = scan(true);
            report::print_diff(&base, &now);
        }
        "rules" => report::print_rules(),
        "compare" => {
            let (Some(fa), Some(fb)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: aiprobe compare <baseline-a> <baseline-b>");
                std::process::exit(2);
            };
            let (Ok(a), Ok(b)) = (report::load_baseline(fa), report::load_baseline(fb)) else {
                eprintln!("cannot read one of the baselines");
                std::process::exit(2);
            };
            report::print_compare(&a, fa, &b, fb);
        }
        "sample" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: aiprobe sample <binary>");
                std::process::exit(2);
            };
            match std::fs::read(path) {
                Ok(bytes) => {
                    let hits = sample::inspect(&bytes);
                    sample::report(path, &hits, sample::elf_note(&bytes));
                    if hits.len() >= 2 {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("cannot read {}: {}", path, e);
                    std::process::exit(2);
                }
            }
        }
        "string" => {
            let Some(text) = args.get(1) else {
                eprintln!("usage: aiprobe string '<command line>'");
                std::process::exit(2);
            };
            let hits = sample::inspect(text.as_bytes());
            sample::report(text, &hits, None);
            if hits.len() >= 2 {
                std::process::exit(1);
            }
        }
        "profiles" => profiles::list(),
        "check" => {
            let Some(spec) = args.get(1) else {
                eprintln!("usage: aiprobe check <profile|manifest.toml>   (see `aiprobe profiles`)");
                std::process::exit(2);
            };
            // A path is a manifest; anything else must be a built-in profile.
            let (title, required): (String, Vec<String>) = if spec.ends_with(".toml") {
                let text = match std::fs::read_to_string(spec) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("cannot read {}: {}", spec, e);
                        std::process::exit(2);
                    }
                };
                let m = match manifest::parse(&text, spec) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("{}", e);
                        std::process::exit(2);
                    }
                };
                let known: Vec<&str> = CLASS_C.iter().map(|a| a.id).collect();
                let bad = manifest::validate(&m, &known);
                for w in &m.warnings {
                    eprintln!("warning: {}", w);
                }
                if !bad.is_empty() {
                    eprintln!("unknown artifact ids: {}", bad.join(", "));
                    std::process::exit(2);
                }
                (format!("{} — {}", m.name, m.description), m.required)
            } else {
                let Some(profile) = profiles::find(spec) else {
                    eprintln!("unknown profile: {}", spec);
                    eprintln!("see `aiprobe profiles`");
                    std::process::exit(2);
                };
                (
                    format!("{} — {}", profile.name, profile.description),
                    profile.required.iter().map(|s| s.to_string()).collect(),
                )
            };

            let hits = scan(false);
            let present: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
            let missing: Vec<&String> = required.iter().filter(|id| !present.contains(&id.as_str())).collect();

            println!("Profile: {}", title);
            println!("Required: {}", required.len());
            for id in &required {
                let ok = present.contains(&id.as_str());
                let value = CLASS_C.iter().find(|a| a.id == id.as_str()).map(|a| a.value).unwrap_or(id);
                println!("  [{}] {}", if ok { "+" } else { "-" }, value);
            }
            let got = required.len() - missing.len();
            println!("\n{}/{} satisfied", got, required.len());
            if missing.is_empty() {
                println!("PASS");
            } else {
                let names: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                println!("FAIL — missing: {}", names.join(", "));
                std::process::exit(1);
            }
        }
        "trace" => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: aiprobe trace <file> \"<label>\"");
                std::process::exit(2);
            };
            let label = args.get(2).filter(|l| !l.starts_with("--"));
            match label {
                Some(label) => {
                    let hits = scan(false);
                    match trace::record(path, label, hits.len(), CLASS_C.len()) {
                        Ok(n) => println!(
                            "Step {}: {}/{} ({:.1}%) — {}",
                            n,
                            hits.len(),
                            CLASS_C.len(),
                            hits.len() as f64 / CLASS_C.len() as f64 * 100.0,
                            label
                        ),
                        Err(e) => {
                            eprintln!("cannot write {}: {}", path, e);
                            std::process::exit(1);
                        }
                    }
                }
                None => match trace::load(path) {
                    Ok(steps) => {
                        if flag("--csv") {
                            trace::csv(&steps);
                        } else {
                            trace::show(&steps);
                        }
                    }
                    Err(e) => {
                        eprintln!("cannot read {}: {}", path, e);
                        std::process::exit(1);
                    }
                },
            }
        }
        "-h" | "--help" | "help" => usage(),
        "-V" | "--version" => println!("aiprobe {VERSION}"),
        other => {
            eprintln!("unknown command: {other}\n");
            usage();
            std::process::exit(2);
        }
    }
}
