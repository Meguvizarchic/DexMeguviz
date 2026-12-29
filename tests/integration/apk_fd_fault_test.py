# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Run the APK descriptor fault test on throwaway files, because it rewrites the ones it opens."""
import argparse
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
for name in ('exe', 'generator', 'dex', 'apk', 'resource'):
    parser.add_argument('--' + name, type=Path, required=True)
args = parser.parse_args()
with tempfile.TemporaryDirectory() as scratch:
    out = Path(scratch) / 'fixtures'
    subprocess.run([sys.executable, '-B', args.generator, '--out', out, '--dex', args.dex], check=True,
                   stdout=subprocess.DEVNULL)
    early, late = out / 'debug-early.apk', out / 'debug-late.apk'
    # Identical bytes, so only the rewrite during the read can explain a digest mismatch.
    data = early.read_bytes()
    late.write_bytes(data)
    code = subprocess.run([args.exe, args.apk, args.resource, early, late, hashlib.sha256(data).hexdigest()]).returncode
sys.exit(code)
