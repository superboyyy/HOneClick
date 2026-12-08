"""Hermetic tests for the on-device boot.img -> profile import path.

These tests compile the production Java classes directly and drive them with
synthetic 6.1/6.18 Images.  No Android SDK, device, firmware or network is
needed.  Run with:

    python3 -m unittest tests.test_kernel_import -v
"""

from __future__ import annotations

import gzip
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
sys.path.insert(0, str(FIXTURES))

from btf_fixture import build_61_btf  # noqa: E402
from import_image import build_import_image  # noqa: E402
from kallsyms_fixture import (  # noqa: E402
    build_legacy_image,
    build_modern_image,
)

BUILD = ROOT / "build" / "kernel-import-tests"
JAVA_HOME = None


def _find_jdk() -> Path:
    candidates: list[Path] = []
    env = os.environ.get("JAVA_HOME")
    if env:
        candidates.append(Path(env))
    candidates.append(Path("/Applications/Android Studio.app/Contents/jbr/Contents/Home"))
    for candidate in candidates:
        if (candidate / "bin" / "javac").is_file():
            return candidate
    javac = shutil.which("javac")
    if javac:
        return Path(javac).resolve().parent.parent
    raise unittest.SkipTest("no JDK found; set JAVA_HOME or install a JDK")


def _run_harness(main_class: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    command = [str(JAVA_HOME / "bin" / "java"), "-cp", str(BUILD), main_class, *args]
    return subprocess.run(command, text=True, capture_output=True, check=check)


class KernelImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        global JAVA_HOME
        JAVA_HOME = _find_jdk()
        if BUILD.exists():
            shutil.rmtree(BUILD)
        BUILD.mkdir(parents=True)
        sources = [
            ROOT / "src/main/java/com/aiden/honoroneclick/KallsymsFinder.java",
            ROOT / "src/main/java/com/aiden/honoroneclick/KernelProfileGenerator.java",
            ROOT / "tests/java/KallsymsHarness.java",
            ROOT / "tests/java/ExtractKernelHarness.java",
            ROOT / "tests/java/GenerateHarness.java",
        ]
        subprocess.run(
            [str(JAVA_HOME / "bin" / "javac"), "-encoding", "UTF-8",
             "-d", str(BUILD), *map(str, sources)],
            check=True,
        )
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.tempdir.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    # ---------------------------------------------------------------- kallsyms

    def _parse_kallsyms(self, image: bytes) -> tuple[int, dict[str, int]]:
        path = self.tmp / "image.bin"
        path.write_bytes(image)
        result = _run_harness("com.aiden.honoroneclick.KallsymsHarness", str(path))
        lines = result.stdout.splitlines()
        self.assertTrue(lines[0].startswith("BASE="), result.stdout)
        base = int(lines[0].split("=", 1)[1], 16)
        symbols: dict[str, int] = {}
        for line in lines[2:]:
            address, name = line.split(maxsplit=1)
            symbols[name] = int(address, 16)
        return base, symbols

    def test_legacy_6_1_layout_uses_image_base(self) -> None:
        symbols = [
            (0, "_text", "T"),
            (0x59FE58, "do_timer_create", "T"),
            (0x14DCA0, "prepare_creds", "T"),
        ]
        image = build_legacy_image(0xFFFFFFC008000000, symbols)
        base, parsed = self._parse_kallsyms(image)
        self.assertEqual(base, 0xFFFFFFC008000000)
        self.assertEqual(parsed["_text"], 0xFFFFFFC008000000)
        self.assertEqual(parsed["do_timer_create"], 0xFFFFFFC00859FE58)
        self.assertEqual(parsed["prepare_creds"], 0xFFFFFFC00814DCA0)

    def test_modern_6_18_layout_uses_image_base(self) -> None:
        symbols = [
            (0, "_text", "T"),
            (0x3AFC58, "do_timer_create", "T"),
            (0x147378, "prepare_creds", "T"),
        ]
        image = build_modern_image(0xFFFFFFC080000000, symbols)
        base, parsed = self._parse_kallsyms(image)
        self.assertEqual(base, 0xFFFFFFC080000000)
        self.assertEqual(parsed["_text"], 0xFFFFFFC080000000)
        self.assertEqual(parsed["do_timer_create"], 0xFFFFFFC0803AFC58)
        self.assertEqual(parsed["prepare_creds"], 0xFFFFFFC080147378)

    def test_garbage_image_is_rejected(self) -> None:
        path = self.tmp / "garbage.bin"
        path.write_bytes(b"\0" * 4096)
        result = _run_harness(
            "com.aiden.honoroneclick.KallsymsHarness", str(path), check=False
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NOT_FOUND", result.stderr)

    # -------------------------------------------------------------- boot image

    @staticmethod
    def _raw_image() -> bytes:
        return b"\0" * 0x38 + b"ARMd" + b"test-kernel-payload" * 64

    def _extract(self, boot: bytes) -> bytes:
        source = self.tmp / "boot.img"
        target = self.tmp / "kernel.bin"
        source.write_bytes(boot)
        _run_harness(
            "com.aiden.honoroneclick.ExtractKernelHarness",
            str(source), str(target),
        )
        return target.read_bytes()

    def test_extract_raw_image(self) -> None:
        raw = self._raw_image()
        self.assertEqual(self._extract(raw), raw)

    def test_extract_android_boot_v4(self) -> None:
        raw = self._raw_image()
        boot = bytearray(4096 + len(raw))
        boot[0:8] = b"ANDROID!"
        struct.pack_into("<I", boot, 8, len(raw))
        struct.pack_into("<I", boot, 20, 4096)  # header size
        struct.pack_into("<I", boot, 40, 4)     # header version
        boot[4096:] = raw
        self.assertEqual(self._extract(bytes(boot)), raw)

    def test_extract_gzipped_image(self) -> None:
        raw = self._raw_image()
        self.assertEqual(self._extract(gzip.compress(raw)), raw)

    def test_vendor_boot_is_rejected(self) -> None:
        path = self.tmp / "vendor_boot.img"
        path.write_bytes(b"VNDRBOOT" + b"\0" * 256)
        result = _run_harness(
            "com.aiden.honoroneclick.ExtractKernelHarness",
            str(path), str(self.tmp / "out.bin"), check=False,
        )
        self.assertNotEqual(result.returncode, 0)

    # ----------------------------------------------------------- full profile

    def _generate(self, image: bytes, check: bool = True) -> dict[str, str]:
        path = self.tmp / "import.image"
        path.write_bytes(image)
        result = _run_harness(
            "com.aiden.honoroneclick.GenerateHarness", str(path), check=check
        )
        if not check:
            return {"returncode": str(result.returncode), "stderr": result.stderr}
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def test_generate_6_1_profile_from_boot_image(self) -> None:
        values = self._generate(build_import_image())
        self.assertEqual(
            values["kernel"], "6.1.157-android14-11-g8ed20bdebf81-test"
        )
        self.assertEqual(values["base"], "0xffffffc008000000")
        self.assertEqual(values["timer"], "0xffffffc008082004")
        self.assertEqual(values["cred"], "0xffffffc008083004")
        self.assertEqual(values["slide_low"], "0x82004")
        self.assertEqual(values["kitimer_size"], "264")       # 0x108
        self.assertEqual(values["kitimer_node"], "120")       # 0x78
        self.assertEqual(values["task_cred"], "2104")         # 0x838
        self.assertEqual(values["cred_size"], "176")          # 0xB0
        self.assertEqual(values["cred_uid"], "4")
        self.assertEqual(values["cred_security"], "120")      # 0x78
        self.assertEqual(values["cred_user"], "128")          # 0x80
        self.assertEqual(values["cred_user_ns"], "136")       # 0x88
        self.assertEqual(values["cred_ucounts"], "144")       # 0x90
        self.assertEqual(values["cred_groups"], "152")        # 0x98

    def test_generate_rejects_missing_timer_call_site(self) -> None:
        image = bytearray(build_import_image())
        struct.pack_into("<I", image, 0x82000, 0xD503201F)  # NOP
        values = self._generate(bytes(image), check=False)
        self.assertNotEqual(values["returncode"], "0")
        self.assertIn("未找到 kmem_cache_alloc 调用点", values["stderr"])

    def test_generate_rejects_missing_vulnerability_call(self) -> None:
        image = bytearray(build_import_image())
        struct.pack_into("<I", image, 0x84008, 0xD503201F)  # NOP posix call
        values = self._generate(bytes(image), check=False)
        self.assertNotEqual(values["returncode"], "0")
        self.assertIn("未找到漏洞调用顺序", values["stderr"])


if __name__ == "__main__":
    unittest.main()
