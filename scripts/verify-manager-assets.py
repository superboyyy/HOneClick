#!/usr/bin/env python3
"""Verify bundled root-manager APKs, certificates, and per-KMI assets."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "src/multi/assets/managers"
ANDROID_HOME = Path(os.environ.get("ANDROID_HOME", "/Users/aiden/Library/Android/sdk"))

EXPECTED = {
    "kernelsu": {
        "package": "me.weishu.kernelsu",
        "version": 32680,
        "cert": "c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6",
        "apk_sha": "b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450",
    },
    "sukisu": {
        "package": "com.sukisu.ultra",
        "version": 41150,
        "cert": "947ae944f3de4ed4c21a7e4f7953ecf351bfa2b36239da37a34111ad29993eef",
        "apk_sha": "6fe64e7bcf9fd768c58f46afea2f27ee9fb85d2783472a7e81334df21e700636",
    },
    "finasu": {
        "package": "me.yuki.fina",
        "version": 33244,
        "cert": "2d89b50aaf1db013c2b6738f973f48b62ea21a3a8d7216bfec3521065d448458",
        "apk_sha": "cc3207f4f56f7e69e16a5746bf495180db9ff2864e4f298017d1bc1109437d93",
    },
}

LABELS = [
    "ELI-125", "PGS-125", "FCP-125", "CGL-125", "CGA-125", "ROD2-125",
    "DNP-125", "BVL-125", "ROL-125", "MLM-125", "AAP-125", "BRM-125",
    "VKJ-125", "AAK-125", "BRS-125", "C7D-136",
]


def tool(name: str) -> str:
    candidates = sorted(ANDROID_HOME.glob(f"build-tools/*/{name}"))
    if not candidates:
        raise SystemExit(f"missing {name} under {ANDROID_HOME}/build-tools")
    return str(candidates[-1])


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def badging(aapt2: str, apk: Path) -> tuple[str, int]:
    out = subprocess.check_output([aapt2, "dump", "badging", str(apk)], text=True, errors="replace")
    pkg = re.search(r"package: name='([^']+)' versionCode='(\d+)'", out)
    if not pkg:
        raise SystemExit(f"cannot parse badging for {apk}")
    return pkg.group(1), int(pkg.group(2))


def cert_sha(apksigner: str, apk: Path) -> str:
    out = subprocess.check_output([apksigner, "verify", "--print-certs", str(apk)],
                                  text=True, errors="replace", stderr=subprocess.STDOUT)
    matches = re.findall(r"SHA-256 digest:\s*([0-9a-fA-F:]+)", out)
    if not matches:
        raise SystemExit(f"no certificate digest for {apk}")
    return matches[0].replace(":", "").lower()


def main() -> int:
    aapt2 = tool("aapt2")
    apksigner = tool("apksigner")
    ok = True
    for manager, expected in EXPECTED.items():
        base = ASSETS / manager
        apk = base / "manager.apk"
        checks = []
        if not apk.exists():
            print(f"FAIL {manager}: missing {apk}")
            ok = False
            continue
        pkg, version = badging(aapt2, apk)
        checks.append(("package", pkg == expected["package"], pkg))
        checks.append(("version", version == expected["version"], version))
        cert = cert_sha(apksigner, apk)
        checks.append(("cert", cert == expected["cert"], cert[:16] + "..."))
        digest = sha256(apk)
        checks.append(("apk_sha", digest == expected["apk_sha"], digest[:16] + "..."))
        checks.append(("ksud", (base / "ksud").exists(), str(base / "ksud")))
        for label in LABELS:
            checks.append((f"lkm/{label}", (base / "lkm" / f"{label}.ko").exists(), ""))
            checks.append((f"syms/{label}", (base / "syms" / f"{label}.txt").exists(), ""))
        for legacy in ("109", "115", "117"):
            checks.append((f"legacy/{legacy}.ko", (base / "legacy" / f"{legacy}.ko").exists(), ""))
        checks.append(("legacy/ko_syms-117.txt", (base / "legacy" / "ko_syms-117.txt").exists(), ""))
        bad = [name for name, good, _ in checks if not good]
        ok &= not bad
        print(f"{'PASS' if not bad else 'FAIL'} {manager}: {len(checks) - len(bad)}/{len(checks)} checks"
              + (f" missing={bad[:5]}" if bad else ""))
    print("ok=" + str(ok))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
