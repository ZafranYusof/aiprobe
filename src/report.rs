//! Output formatting. Hand-rolled JSON — no serde dependency.

use crate::probe::Hit;
use crate::artifacts::{Kind, CLASS_C};

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn score_of(hits: &[Hit]) -> usize {
    hits.iter().filter(|h| h.class_c).count()
}

fn verdict(score: usize) -> &'static str {
    match score {
        0 => "sandbox-like: no AI environment at all",
        1..=3 => "weak: a few AI artifacts, most probes would miss",
        4..=7 => "partial: plausible, but a full scan still stands out",
        8..=10 => "convincing: matches a real AI workstation",
        _ => "host-grade: indistinguishable from a developer machine",
    }
}

pub fn print_text(hits: &[Hit], verbose: bool) {
    let score = score_of(hits);
    let total = CLASS_C.len();

    for a in CLASS_C {
        match hits.iter().find(|h| h.id == a.id) {
            Some(h) => println!("  [+] {:<26} {}", a.value, h.detail.as_deref().unwrap_or("present")),
            None => println!("  [-] {:<26} missing", a.value),
        }
    }

    println!("\nAIprint score: {}/{}  ({:.0}%)", score, total, score as f64 / total as f64 * 100.0);
    println!("Verdict: {}", verdict(score));

    if verbose {
        let extra: Vec<&Hit> = hits.iter().filter(|h| !h.class_c).collect();
        if !extra.is_empty() {
            println!("\nExtended surface ({}):", extra.len());
            for h in extra {
                println!("  [~] {:<10} {:<26} {}",
                         h.kind, h.value, h.detail.as_deref().unwrap_or("present"));
            }
        }
    }
}

pub fn print_json(hits: &[Hit], verbose: bool) {
    let score = score_of(hits);
    print!("{{\"version\":\"{}\",", env!("CARGO_PKG_VERSION"));
    print!("\"class_c_found\":{},\"class_c_total\":{},", score, CLASS_C.len());
    print!("\"score_pct\":{:.1},", score as f64 / CLASS_C.len() as f64 * 100.0);
    print!("\"verdict\":\"{}\",", esc(verdict(score)));
    print!("\"hits\":[");
    let shown: Vec<&Hit> = if verbose { hits.iter().collect() } else {
        hits.iter().filter(|h| h.class_c).collect()
    };
    for (i, h) in shown.iter().enumerate() {
        if i > 0 { print!(","); }
        print!("{{\"id\":\"{}\",\"kind\":\"{}\",\"value\":\"{}\",\"tool\":\"{}\",\"class_c\":{}",
               esc(&h.id), esc(&h.kind), esc(&h.value), esc(&h.tool), h.class_c);
        match &h.detail {
            Some(d) => print!(",\"detail\":\"{}\"}}", esc(d)),
            None => print!("}}"),
        }
    }
    println!("]}}");
}

// ---- baseline / diff -------------------------------------------------------

/// Baseline file: one `id<TAB>value` line per artifact found. Tab beats a
/// structured format here because the file stays greppable and diffable with
/// ordinary tools.
pub fn save_baseline(path: &str, hits: &[Hit]) -> std::io::Result<()> {
    let mut out = String::new();
    for h in hits {
        out.push_str(&h.id);
        out.push('\t');
        out.push_str(&h.value);
        out.push('\n');
    }
    std::fs::write(path, out)
}

pub fn load_baseline(path: &str) -> std::io::Result<Vec<(String, String)>> {
    let raw = std::fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match l.split_once('\t') {
            Some((id, value)) => (id.to_string(), value.to_string()),
            None => (l.trim().to_string(), l.trim().to_string()),
        })
        .collect())
}

pub fn print_diff(baseline: &[(String, String)], now: &[Hit]) {
    let present: Vec<&str> = now.iter().map(|h| h.id.as_str()).collect();

    let lost: Vec<&(String, String)> = baseline
        .iter()
        .filter(|(id, _)| !present.contains(&id.as_str()))
        .collect();
    let gained: Vec<&Hit> = now
        .iter()
        .filter(|h| !baseline.iter().any(|(id, _)| *id == h.id))
        .collect();

    println!("Baseline artifacts: {}", baseline.len());
    println!("Current artifacts:  {}\n", now.len());

    if lost.is_empty() && gained.is_empty() {
        println!("No drift. Environment matches the baseline.");
        return;
    }

    if !lost.is_empty() {
        println!("REGRESSED ({} present before, gone now):", lost.len());
        for (id, value) in &lost {
            println!("  [-] {:<28} {}", id, value);
        }
    }
    if !gained.is_empty() {
        println!("\nIMPROVED ({} new):", gained.len());
        for h in &gained {
            println!("  [+] {:<28} {}", h.id, h.value);
        }
    }

    println!("\nDrift: -{} / +{}", lost.len(), gained.len());
    println!("Hint: `aiprobe spoof` restores the directory artifacts a sandbox reset removed.");
}

// ---- two-machine comparison ------------------------------------------------

/// Compare two hosts by their baseline files. Answers "which of these is worse"
/// without spinning up and scanning both again.
pub fn print_compare(a: &[(String, String)], a_name: &str, b: &[(String, String)], b_name: &str) {
    let ids_a: Vec<&str> = a.iter().map(|(id, _)| id.as_str()).collect();
    let ids_b: Vec<&str> = b.iter().map(|(id, _)| id.as_str()).collect();

    let only_a: Vec<&str> = ids_a.iter().copied().filter(|i| !ids_b.contains(i)).collect();
    let only_b: Vec<&str> = ids_b.iter().copied().filter(|i| !ids_a.contains(i)).collect();
    let shared = ids_a.iter().filter(|i| ids_b.contains(i)).count();

    println!("{:<28} {}", a_name, a.len());
    println!("{:<28} {}", b_name, b.len());
    println!("{:<28} {}", "(shared)", shared);

    if only_a.len() == only_b.len() {
        println!("\nBalanced: neither host stands out by count alone.");
    } else {
        let (weaker, worse) = if a.len() < b.len() { (a_name, &only_b) } else { (b_name, &only_a) };
        println!("\nWeaker host: {} ({} fewer)", weaker, worse.len());
    }

    if !only_a.is_empty() {
        println!("\nOnly on {}:", a_name);
        for i in &only_a {
            println!("  {}", i);
        }
    }
    if !only_b.is_empty() {
        println!("\nOnly on {}:", b_name);
        for i in &only_b {
            println!("  {}", i);
        }
    }
}

// ---- YARA candidates -------------------------------------------------------

/// One rule per Class C artifact, matching the string a probing binary has to
/// embed to look for it. These catch environment-aware samples by their probe
/// pattern rather than by behaviour, so they work on packed binaries.
pub fn print_rules() {
    println!("// aiprobe {} — YARA candidates\n", env!("CARGO_PKG_VERSION"));
    println!("// Each rule matches a Unicode string a sample must embed to run the");
    println!("// corresponding probe. Two encodings per artifact: ASCII and UTF-16LE");
    println!("// (wide strings, as built by MSVC for W-API variants).");
    println!("// Expect noise on generic paths — treat a match as a signal, not a verdict.\n");

    for a in CLASS_C {
        let (needle, note) = match a.kind {
            Kind::Dir => (a.value, "directory"),
            Kind::Env => (a.value, "environment variable"),
            Kind::Port => continue,
            Kind::Package => continue,
        };

        let rule_name = format!("ai_probe_{}", a.id.replace('-', "_"));
        println!("rule {} {{", rule_name);
        println!("    meta:");
        println!("        description = \"{} probe: {}\"", note, a.tool);
        println!("        artifact = \"{}\"", a.value);
        println!("        source = \"aiprobe\"");
        println!("    strings:");
        println!("        $ascii = \"{}\" ascii", needle);
        println!("        $wide  = \"{}\" wide", needle);
        println!("    condition:");
        println!("        any of them");
        println!("}}\n");
    }

    println!("// Port artifacts need numeric comparison against connect() arguments.");
    println!("// A 16-bit immediate is too short to be reliable on its own; pair it with");
    println!("// the literal port string a sample usually logs:");
    for a in CLASS_C.iter().filter(|a| matches!(a.kind, Kind::Port)) {
        println!("rule ai_probe_port_{} {{", a.id.replace('-', "_"));
        println!("    meta:");
        println!("        description = \"local port probe: {}\"", a.tool);
        println!("        source = \"aiprobe\"");
        println!("    strings:");
        println!("        $p = \"{}\" ascii", a.value);
        println!("        $w = \"127.0.0.1:{}\" wide", a.value);
        println!("    condition:");
        println!("        any of them");
        println!("}}\n");
    }
}
