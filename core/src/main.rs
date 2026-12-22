use seedcore_lab::api::{self, ApiConfig, BackendMode};
use std::env;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;

mod gguf_header;
use gguf_header::is_big_endian_gguf;

fn fail(message: impl AsRef<str>) -> ! {
    eprintln!("orion-linuxone-core: {}", message.as_ref());
    std::process::exit(2);
}

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| fail(format!("required setting {name} is missing")))
}

fn sha256(path: &Path) -> String {
    // Use the same SHA-256 implementation already present in the Rust dependency graph.
    use sha2::{Digest, Sha256};
    let mut file = File::open(path).unwrap_or_else(|e| fail(format!("cannot open model: {e}")));
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let count = file.read(&mut buffer).unwrap_or_else(|e| fail(format!("cannot read model: {e}")));
        if count == 0 { break; }
        hash.update(&buffer[..count]);
    }
    format!("{:x}", hash.finalize())
}

fn main() {
    if env::consts::ARCH != "s390x" {
        fail("this core build is for IBM LinuxOne s390x only");
    }
    if cfg!(target_endian = "little") {
        fail("LinuxOne fallback requires a Big-Endian GGUF runtime build; this target is little-endian");
    }

    let backend_name = env::var("ORION_CORE_BACKEND").unwrap_or_else(|_| "pseudo".to_string());
    let (backend, default_port) = match backend_name.as_str() {
        "pseudo" => (BackendMode::PseudoOnly, 8766u16),
        "gguf" => (BackendMode::Gguf, 8767u16),
        _ => fail("ORION_CORE_BACKEND must be exactly pseudo or gguf"),
    };

    let token = required("ORION_CORE_TOKEN");
    if token.len() < 32 {
        fail("ORION_CORE_TOKEN must be at least 32 characters");
    }
    let addr = env::var("ORION_CORE_ADDR").unwrap_or_else(|_| format!("127.0.0.1:{default_port}"));
    let parsed: SocketAddr = addr.parse().unwrap_or_else(|_| fail("ORION_CORE_ADDR must be a valid loopback socket address"));
    if !parsed.ip().is_loopback() {
        fail("core API must remain loopback-only; public ingress requires separate owner approval");
    }

    let checkpoint = env::var("ORION_CHIMERA_CHECKPOINT")
        .unwrap_or_else(|_| "keimkern-scaled.ckpt".to_string());
    let session_dir = env::var("ORION_SESSION_DIR")
        .unwrap_or_else(|_| "/var/lib/orion-linuxone/sessions".to_string());
    env::set_var("XDG_DATA_HOME", "/var/lib/orion-linuxone");
    env::set_var("KEIMKERN_AUTO_IMPORT_COMMUNITY_PACKS", "0");

    let gguf_model_path = if backend == BackendMode::Gguf {
        let path_text = required("ORION_LFM_GGUF_PATH");
        let path = Path::new(&path_text);
        if !path.is_file() {
            fail("configured LFM2.5 model file does not exist");
        }
        if !is_big_endian_gguf(path) {
            fail("configured model does not have a supported Big-Endian GGUF header");
        }
        let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        if !filename.contains("lfm2.5-1.2b-thinking") || !(filename.contains("-be") || filename.contains(".be.")) {
            fail("only the verified Big-Endian LFM2.5-1.2B-Thinking artifact is allowed; rename is not a substitute for conversion");
        }
        let expected = required("ORION_LFM_GGUF_SHA256").to_ascii_lowercase();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            fail("ORION_LFM_GGUF_SHA256 must be the 64-character digest of the validated converted artifact");
        }
        let actual = sha256(path);
        if actual != expected {
            fail(format!("LFM GGUF SHA-256 mismatch (expected {}, got {})", expected, actual));
        }
        Some(path_text)
    } else {
        None
    };

    let config = ApiConfig {
        addr: addr.clone(),
        checkpoint,
        token: Some(token),
        session_dir: Some(session_dir),
        backend,
        public_api: false,
        gguf_model_path,
        ..ApiConfig::default()
    };
    eprintln!("starting private Orion-Synthexis {:?} core on {}", backend, addr);
    if let Err(error) = api::serve(&config) {
        fail(error);
    }
}
