//! AI-environment artifact catalogue.
//!
//! Derived from the AIprint measurement study (arXiv:2607.14434), which
//! extracted 450 artifacts from 284 open-source AI projects and found that 12
//! of them (Class C) appear on every AI-capable host and on no evaluated
//! sandbox backend.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dir,
    Env,
    #[allow(dead_code)]
    Port,
    Package,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Dir => "dir",
            Kind::Env => "env",
            Kind::Port => "port",
            Kind::Package => "package",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Artifact {
    pub id: &'static str,
    pub kind: Kind,
    /// Value interpreted per kind: path fragment, var name, port number, package name.
    pub value: &'static str,
    /// Class C artifacts are host-exclusive: present on real AI hosts, absent
    /// from all seven sandbox backends measured in the study.
    pub class_c: bool,
    pub tool: &'static str,
}

pub const CLASS_C: &[Artifact] = &[
    Artifact { id: "ai-ide-cursor",  kind: Kind::Dir,     value: ".cursor",             class_c: true, tool: "Cursor AI" },
    Artifact { id: "ai-ide-claude",  kind: Kind::Dir,     value: ".claude",             class_c: true, tool: "Claude Code" },
    Artifact { id: "ai-ide-copilot", kind: Kind::Dir,     value: ".copilot",            class_c: true, tool: "GitHub Copilot" },
    Artifact { id: "ai-ide-gemini",  kind: Kind::Dir,     value: ".gemini",             class_c: true, tool: "Gemini CLI" },
    Artifact { id: "ml-cache-hf",    kind: Kind::Dir,     value: ".cache/huggingface",  class_c: true, tool: "HuggingFace Hub" },
    Artifact { id: "llm-data-ollama",kind: Kind::Dir,     value: ".ollama",             class_c: true, tool: "Ollama" },
    Artifact { id: "py-env-conda",   kind: Kind::Dir,     value: ".conda",              class_c: true, tool: "Anaconda" },
    Artifact { id: "nb-jupyter-dir", kind: Kind::Dir,     value: ".jupyter",            class_c: true, tool: "Jupyter" },
    Artifact { id: "gpu-cuda-path",  kind: Kind::Env,     value: "CUDA_PATH",           class_c: true, tool: "NVIDIA CUDA" },
    Artifact { id: "api-openai-key", kind: Kind::Env,     value: "OPENAI_API_KEY",      class_c: true, tool: "OpenAI SDK" },
    Artifact { id: "llm-port-ollama",kind: Kind::Port,    value: "11434",               class_c: true, tool: "Ollama server" },
    Artifact { id: "nb-port-jupyter",kind: Kind::Port,    value: "8888",                class_c: true, tool: "Jupyter server" },
];

/// Additional directories seen across AI projects but not host-exclusive.
pub const EXTRA_DIRS: &[(&str, &str)] = &[
    (".lmstudio", "LM Studio"),
    (".gradio", "Gradio"),
    (".cache/whisper", "OpenAI Whisper"),
    (".cache/torch", "PyTorch"),
    (".cache/huggingface/hub", "HuggingFace Hub"),
    (".anthropic", "Anthropic"),
    (".config/gh", "GitHub CLI"),
    (".vscode/extensions", "VS Code"),
    (".continue", "Continue.dev"),
    (".aider", "Aider"),
    (".codeium", "Codeium"),
    (".tabnine", "Tabnine"),
    (".windsurf", "Windsurf"),
    (".zed", "Zed"),
    (".trae", "Trae"),
];

/// Additional environment variables.
pub const EXTRA_ENVS: &[(&str, &str)] = &[
    ("ANTHROPIC_API_KEY", "Anthropic"),
    ("HF_TOKEN", "HuggingFace"),
    ("HUGGING_FACE_HUB_TOKEN", "HuggingFace"),
    ("OLLAMA_HOST", "Ollama"),
    ("OLLAMA_MODELS", "Ollama"),
    ("OPENAI_BASE_URL", "OpenAI SDK"),
    ("OPENAI_ORG_ID", "OpenAI SDK"),
    ("GEMINI_API_KEY", "Google Gemini"),
    ("GOOGLE_API_KEY", "Google AI"),
    ("MISTRAL_API_KEY", "Mistral"),
    ("GROQ_API_KEY", "Groq"),
    ("TOGETHER_API_KEY", "Together AI"),
    ("COHERE_API_KEY", "Cohere"),
    ("REPLICATE_API_TOKEN", "Replicate"),
    ("XAI_API_KEY", "xAI"),
    ("DEEPSEEK_API_KEY", "DeepSeek"),
    ("PERPLEXITY_API_KEY", "Perplexity"),
    ("LANGCHAIN_API_KEY", "LangChain"),
    ("LANGCHAIN_TRACING_V2", "LangChain"),
    ("CONDA_PREFIX", "Anaconda"),
    ("CONDA_DEFAULT_ENV", "Anaconda"),
    ("VIRTUAL_ENV", "Python venv"),
    ("JUPYTER_RUNTIME_DIR", "Jupyter"),
    ("TRANSFORMERS_CACHE", "HuggingFace"),
    ("TORCH_HOME", "PyTorch"),
];

/// Additional local service ports.
pub const EXTRA_PORTS: &[(&str, &str)] = &[
    ("1234", "LM Studio"),
    ("7860", "Gradio"),
    ("8000", "vLLM / generic API"),
    ("8080", "generic LLM proxy"),
    ("5000", "generic ML server"),
    ("3000", "Open WebUI"),
    ("6333", "Qdrant"),
    ("19530", "Milvus"),
    ("8123", "Chroma"),
    ("9200", "Elasticsearch"),
    ("20218", "9Router"),
    ("1430", "enowx"),
    ("20128", "9Router (alt)"),
];

/// Python packages that signal an ML/AI toolchain.
pub const PACKAGES: &[(&str, &str)] = &[
    ("torch", "PyTorch"),
    ("tensorflow", "TensorFlow"),
    ("transformers", "HuggingFace"),
    ("langchain", "LangChain"),
    ("openai", "OpenAI SDK"),
    ("anthropic", "Anthropic SDK"),
    ("chromadb", "ChromaDB"),
    ("sentence_transformers", "Sentence Transformers"),
    ("huggingface_hub", "HuggingFace Hub"),
    ("datasets", "HuggingFace Datasets"),
    ("accelerate", "HuggingFace Accelerate"),
    ("peft", "HuggingFace PEFT"),
    ("vllm", "vLLM"),
    ("ollama", "Ollama SDK"),
    ("llama_index", "LlamaIndex"),
    ("litellm", "LiteLLM"),
    ("diffusers", "Diffusers"),
    ("spacy", "spaCy"),
    ("sklearn", "scikit-learn"),
    ("numpy", "NumPy"),
];
