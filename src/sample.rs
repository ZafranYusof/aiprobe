//! Static check of a binary: does it probe the AI surface?
//!
//! A sample that looks for `.cursor`, `OPENAI_API_KEY` or port 11434 is
//! environment-aware and may stay dormant inside a sandbox. Matching is done on
//! embedded strings in both ASCII and UTF-16LE, because MSVC compiles
//! `PathFileExistsW` calls with wide literals — a pure ASCII grep misses the
//! normal build.
//!
//! This is deliberately not a YARA engine. It answers one question per file and
//! gives a verdict, which a rule file does not.

use crate::artifacts::{Kind, CLASS_C};

pub struct SampleHit {
    pub id: &'static str,
    pub artifact: &'static str,
    pub kind: &'static str,
    pub wide: bool,
}

fn wide_of(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

pub fn inspect(bytes: &[u8]) -> Vec<SampleHit> {
    let mut hits = Vec::new();
    for a in CLASS_C {
        // Ports are 16-bit immediates; only the address form is distinctive.
        let (needle, kind) = match a.kind {
            Kind::Port => continue,
            Kind::Package => continue,
            Kind::Dir => (a.value, "path"),
            Kind::Env => (a.value, "env"),
        };
        if needle.is_empty() {
            continue;
        }
        let ascii = needle.as_bytes();
        let wide = wide_of(needle);

        let hit_ascii = bytes.windows(ascii.len()).any(|w| w == ascii);
        let hit_wide = bytes.windows(wide.len()).any(|w| w == wide.as_slice());
        if hit_ascii || hit_wide {
            hits.push(SampleHit {
                id: a.id,
                artifact: a.value,
                kind,
                wide: hit_wide && !hit_ascii,
            });
        }
    }
    hits
}

pub fn report(path: &str, hits: &[SampleHit]) {
    println!("Sample: {}", path);
    if hits.is_empty() {
        println!("No AI-surface probes found.");
        println!("Verdict: likely environment-agnostic — captcha/VM checks only, or none.");
        return;
    }

    for h in hits {
        let enc = if h.wide { "wide" } else { "ascii" };
        println!("  [{}] {:<26} ({}, {})", h.kind, h.artifact, h.id, enc);
    }

    let env = hits.iter().filter(|h| h.kind == "env").count();
    let paths = hits.iter().filter(|h| h.kind == "path").count();
    let wide = hits.iter().filter(|h| h.wide).count();

    println!("\n{} probe(s): {} paths, {} env", hits.len(), paths, env);
    if wide > 0 {
        println!("{} matched as UTF-16 only — a wide-string build, i.e. W-API calls.", wide);
    }

    let verdict = match hits.len() {
        0..=1 => "weak: probably incidental, could be a path constant",
        2..=4 => "moderate: plausibly an environment check",
        _ => "strong: consistent with a deliberate AI-surface probe",
    };
    println!("Verdict: {}", verdict);
}
