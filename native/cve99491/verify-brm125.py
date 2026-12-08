#!/usr/bin/env python3
"""Static consistency check for the BRM-AN00 125 99491 port."""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'native/cve99491/exp125.c'
SYMS = ROOT / 'assets/syms-brm125.txt'


def defines(text):
    out = {}
    for m in re.finditer(r'^#define\s+(\w+)\s+([0-9a-fA-Fx]+)ULL?\s*$', text, re.M):
        out[m.group(1)] = int(m.group(2), 0)
    return out


def load_syms(path):
    out = {}
    for line in path.read_text().splitlines():
        p = line.split()
        if len(p) == 3:
            out[p[2]] = int(p[0], 16)
    return out


def main():
    d = defines(SRC.read_text())
    s = load_syms(SYMS)
    checks = []
    checks.append(('TIMER_LINK', d['TIMER_LINK'], s['do_timer_create'] + 0xb8))
    checks.append(('CRED_LINK', d['CRED_LINK'], s['prepare_creds'] + 0x2c))
    checks.append(('AVC_LINK', d['AVC_LINK'], s['avc_update_node'] + 0x54))
    checks.append(('SELINUX_LINK', d['SELINUX_LINK'], s['selinux_state']))
    checks.append(('TIMER_SITE_LOW', d['TIMER_SITE_LOW'], d['TIMER_LINK'] & 0x1fffff))
    ok = True
    for name, got, want in checks:
        good = got == want
        ok &= good
        print(f'{"PASS" if good else "FAIL"} {name}: {got:#x} expected {want:#x}')
    avc_lows = set(int(x, 16) for x in re.findall(r'low != (0x[0-9a-fA-F]+)UL', SRC.read_text()))
    want_lows = {
        (s['avc_update_node'] + 0x54) & 0x1fffff,
        (s['avc_compute_av'] + 0x90) & 0x1fffff,
    }
    good = avc_lows == want_lows
    ok &= good
    print(f'{"PASS" if good else "FAIL"} AVC trace lows: {sorted(hex(x) for x in avc_lows)} '
          f'expected {sorted(hex(x) for x in want_lows)}')
    print(f'{"PASS" if s.get("wacom_remove_shared_data") == 0xffffffc080fc9334 else "FAIL"} '
          f'wacom_remove_shared_data: {s.get("wacom_remove_shared_data", 0):#x}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
