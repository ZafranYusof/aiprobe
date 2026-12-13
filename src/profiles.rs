//! Fixture profiles: named sets of artifacts a machine "should" have.
//!
//! A bare score says nothing about whether a specific sandbox is good enough.
//! Profiles let you assert an intent — "this box is meant to look like an AI
//! developer workstation" — and then measure the machine against it, pass/fail.
//!
//! Profiles are deliberately small and hand-written. A profile derived
//! automatically from one machine would just encode that machine's accidents.

pub struct Profile {
    pub name: &'static str,
    pub description: &'static str,
    /// Artifact ids that must be present for the machine to pass.
    pub required: &'static [&'static str],
}

pub const PROFILES: &[Profile] = &[
    Profile {
        name: "minimal-ai",
        description: "smallest set that stops a shallow scan from standing out",
        required: &[
            "ai-ide-cursor",
            "ai-ide-claude",
            "ml-cache-hf",
            "llm-data-ollama",
        ],
    },
    Profile {
        name: "ai-workstation",
        description: "a developer box used for local model work",
        required: &[
            "ai-ide-cursor",
            "ai-ide-claude",
            "ai-ide-copilot",
            "ai-ide-gemini",
            "ml-cache-hf",
            "llm-data-ollama",
            "py-env-conda",
            "nb-jupyter-dir",
            "api-openai-key",
            "llm-port-ollama",
        ],
    },
    Profile {
        name: "ml-researcher",
        description: "a GPU box for training, expected to have CUDA and notebooks",
        required: &[
            "ai-ide-claude",
            "ml-cache-hf",
            "llm-data-ollama",
            "gpu-cuda-path",
            "nb-jupyter-dir",
            "nb-port-jupyter",
        ],
    },
];

pub fn find(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

pub fn list() {
    println!("Profiles (assert what a machine should look like):\n");
    for p in PROFILES {
        println!("  {:<16} {} required — {}", p.name, p.required.len(), p.description);
    }
    println!("\nUse: aiprobe check <profile>");
}
