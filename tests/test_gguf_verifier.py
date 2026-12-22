import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
VERIFIER = PACKAGE_ROOT / "scripts" / "verify-gguf.sh"


class GGUFVerifierTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory(prefix="orion-gguf-verifier-")
        self.addCleanup(self.tempdir.cleanup)
        self.directory = Path(self.tempdir.name)

    def run_verifier(self, *, magic=b"GGUF", version=3, endian="big"):
        name = "LFM2.5-1.2B-Thinking-Q4_K_M-BE-synthetic.gguf"
        model = self.directory / name
        data = magic + version.to_bytes(4, endian) + b"synthetic-test-payload"
        model.write_bytes(data)
        env = os.environ.copy()
        env["ORION_LFM_GGUF_SHA256"] = hashlib.sha256(data).hexdigest()
        return subprocess.run(
            ["bash", str(VERIFIER), str(model)],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )

    def test_accepts_supported_big_endian_versions_with_matching_hash(self):
        for version in (1, 2, 3):
            with self.subTest(version=version):
                result = self.run_verifier(version=version, endian="big")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Pinned GGUF SHA-256 verified", result.stdout)

    def test_rejects_little_endian_header_even_when_name_and_hash_match(self):
        result = self.run_verifier(version=3, endian="little")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a supported big-endian version", result.stderr)

    def test_rejects_non_gguf_magic(self):
        result = self.run_verifier(magic=b"NOPE", version=3, endian="big")
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not have GGUF magic", result.stderr)

    def test_rejects_unsupported_version(self):
        result = self.run_verifier(version=4, endian="big")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not a supported big-endian version", result.stderr)


if __name__ == "__main__":
    unittest.main()
