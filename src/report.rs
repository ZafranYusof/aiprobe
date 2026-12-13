//! Output formatting. Hand-rolled JSON — no serde dependency.

use crate::probe::Hit;
use crate::artifacts::CLASS_C;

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
