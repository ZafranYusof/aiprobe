//! Cumulative installation tracing.
//!
//! The paper's central causal experiment ran 214 cumulative installation steps
//! on a clean machine and watched the AIprint detection rate climb from 0.6% to
//! 17.8% while the traditional VM baseline stayed flat. This module reproduces
//! that measurement loop locally: record a scan after every step, then plot the
//! curve.
//!
//! Storage is TSV, one row per step, so the trace file diffs and greps like any
//! other text file.

use std::io;

pub struct Step {
    pub n: usize,
    pub ts: u64,
    pub found: usize,
    pub total: usize,
    pub label: String,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clean(label: &str) -> String {
    label.replace(['\t', '\n', '\r'], " ").trim().to_string()
}

/// Append one step. Creates the trace file if absent.
pub fn record(path: &str, label: &str, found: usize, total: usize) -> io::Result<usize> {
    let existing = load(path).unwrap_or_default();
    let n = existing.len() + 1;
    let line = format!("{}\t{}\t{}\t{}\t{}\n", n, now_secs(), found, total, clean(label));
    let mut content = String::new();
    if let Ok(prev) = std::fs::read_to_string(path) {
        content.push_str(&prev);
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
    }
    content.push_str(&line);
    std::fs::write(path, content)?;
    Ok(n)
}

pub fn load(path: &str) -> io::Result<Vec<Step>> {
    let raw = std::fs::read_to_string(path)?;
    let mut steps = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 5 {
            continue;
        }
        let n = parts[0].parse().unwrap_or(steps.len() + 1);
        let ts = parts[1].parse().unwrap_or(0);
        let found = parts[2].parse().unwrap_or(0);
        let total = parts[3].parse::<usize>().unwrap_or(12).max(1);
        let label = parts[4..].join(" ");
        steps.push(Step { n, ts, found, total, label });
    }
    Ok(steps)
}

pub fn show(steps: &[Step]) {
    if steps.is_empty() {
        println!("Empty trace. Record a step first:");
        println!("  aiprobe trace <file> \"<label>\"");
        return;
    }

    let width = 24usize;
    let max_label = steps.iter().map(|s| s.label.len()).max().unwrap_or(0).min(40);

    println!(
        "{:>4}  {:>5}  {:>6}  {:<w$}  {}",
        "#",
        "found",
        "score",
        "curve",
        "step",
        w = width
    );
    println!("{}", "-".repeat(30 + width + max_label));

    let mut prev: Option<usize> = None;
    let mut first_score = 0.0f64;

    for (i, s) in steps.iter().enumerate() {
        let pct = s.found as f64 / s.total as f64 * 100.0;
        if i == 0 {
            first_score = pct;
        }
        let filled = ((s.found as f64 / s.total as f64) * width as f64).round() as usize;
        let bar = format!("{}{}", "█".repeat(filled), "·".repeat(width - filled));

        let delta = match prev {
            Some(p) if s.found > p => format!(" +{}", s.found - p),
            Some(p) if s.found < p => format!(" -{}", p - s.found),
            Some(_) => String::new(),
            None => String::new(),
        };

        println!(
            "{:>4}  {:>5}  {:>5.1}%  {}  {}{}",
            s.n, s.found, pct, bar, s.label, delta
        );
        prev = Some(s.found);
    }

    let last = steps.last().unwrap();
    let last_score = last.found as f64 / last.total as f64 * 100.0;
    println!("{}", "-".repeat(30 + width + max_label));
    println!(
        "{} steps: {:.1}% → {:.1}% (Δ{:+.1} points)",
        steps.len(),
        first_score,
        last_score,
        last_score - first_score
    );
    println!("Each step is a fresh full scan, not a delta — drift shows up as a drop.");
}

pub fn csv(steps: &[Step]) {
    println!("step,epoch,found,total,score_pct,label");
    for s in steps {
        let pct = s.found as f64 / s.total as f64 * 100.0;
        let label = if s.label.contains(',') || s.label.contains('"') {
            format!("\"{}\"", s.label.replace('"', "\"\""))
        } else {
            s.label.clone()
        };
        println!("{},{},{},{},{:.1},{}", s.n, s.ts, s.found, s.total, pct, label);
    }
}
