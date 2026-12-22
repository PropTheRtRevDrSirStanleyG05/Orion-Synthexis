use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Return true only for a GGUF header whose version bytes encode a supported
/// big-endian version. GGUF keeps the `GGUF` magic unchanged across endianness.
pub fn is_big_endian_gguf_header(header: &[u8; 8]) -> bool {
    if &header[..4] != b"GGUF" {
        return false;
    }
    let version_be = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let version_le = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    (1..=3).contains(&version_be) && !(1..=3).contains(&version_le)
}

/// Read and check the first eight bytes of a candidate GGUF file.
pub fn is_big_endian_gguf(path: &Path) -> bool {
    let mut header = [0u8; 8];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && is_big_endian_gguf_header(&header)
}

#[cfg(test)]
mod tests {
    use super::{is_big_endian_gguf, is_big_endian_gguf_header};
    use std::path::PathBuf;

    fn header(magic: &[u8; 4], version: [u8; 4]) -> [u8; 8] {
        let mut result = [0u8; 8];
        result[..4].copy_from_slice(magic);
        result[4..].copy_from_slice(&version);
        result
    }

    fn temporary_file(name: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "orion-gguf-header-{}-{name}.gguf",
            std::process::id()
        ));
        std::fs::write(&path, bytes).expect("write synthetic GGUF header");
        path
    }

    #[test]
    fn accepts_supported_big_endian_versions() {
        for version in 1u32..=3 {
            let bytes = header(b"GGUF", version.to_be_bytes());
            assert!(is_big_endian_gguf_header(&bytes), "version {version}");
        }
    }

    #[test]
    fn rejects_little_endian_headers_even_with_gguf_magic() {
        for version in 1u32..=3 {
            let bytes = header(b"GGUF", version.to_le_bytes());
            assert!(!is_big_endian_gguf_header(&bytes), "version {version}");
        }
    }

    #[test]
    fn rejects_bad_magic_and_unsupported_versions() {
        assert!(!is_big_endian_gguf_header(&header(b"NOPE", 3u32.to_be_bytes())));
        assert!(!is_big_endian_gguf_header(&header(b"GGUF", 4u32.to_be_bytes())));
        assert!(!is_big_endian_gguf_header(&header(b"GGUF", 0u32.to_be_bytes())));
    }

    #[test]
    fn reads_synthetic_big_and_little_endian_files() {
        let be = temporary_file("be", &header(b"GGUF", 3u32.to_be_bytes()));
        let le = temporary_file("le", &header(b"GGUF", 3u32.to_le_bytes()));
        assert!(is_big_endian_gguf(&be));
        assert!(!is_big_endian_gguf(&le));
        std::fs::remove_file(be).expect("remove synthetic BE file");
        std::fs::remove_file(le).expect("remove synthetic LE file");
    }
}
