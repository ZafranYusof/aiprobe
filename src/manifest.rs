//! Profiles loaded from a file, so a new case does not need a rebuild.
//!
//! Format is line-oriented on purpose. A parser that fits in one screen beats a
//! dependency, and a manifest is meant to be written by hand in an editor:
//!
//! ```text
//! name = my-sandbox
//! description = the sandbox the malware team runs
//! require = ai-ide-cursor
//! require = ml-cache-hf
//! ```
//!
//! Unknown keys are reported, never silently ignored — a typo in `require`
//! otherwise produces a manifest that passes everything.

pub struct Manifest {
    pub name: String,
    pub description: String,
    pub required: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn parse(text: &str, origin: &str) -> Result<Manifest, String> {
    let mut m = Manifest {
        name: origin.to_string(),
        description: String::new(),
        required: Vec::new(),
        warnings: Vec::new(),
    };

    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            m.warnings.push(format!("line {}: no '=' — {}", n + 1, line));
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        if value.is_empty() {
            m.warnings.push(format!("line {}: empty value for {}", n + 1, key));
            continue;
        }
        match key {
            "name" => m.name = value.to_string(),
            "description" => m.description = value.to_string(),
            "require" => m.required.push(value.to_string()),
            other => m.warnings.push(format!("line {}: unknown key '{}'", n + 1, other)),
        }
    }

    if m.required.is_empty() {
        return Err(format!("{}: no `require` lines", origin));
    }
    Ok(m)
}

/// Reject ids that are not in the catalogue, so a manifest cannot assert an
/// artifact this build does not know how to find.
pub fn validate(m: &Manifest, known: &[&str]) -> Vec<String> {
    m.required
        .iter()
        .filter(|id| !known.contains(&id.as_str()))
        .cloned()
        .collect()
}
