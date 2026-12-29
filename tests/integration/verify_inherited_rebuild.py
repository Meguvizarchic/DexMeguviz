# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Regenerate all project-original hierarchy fixtures and compare bytes."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

p=argparse.ArgumentParser()
p.add_argument('--generator',type=Path,required=True)
p.add_argument('--oracle',type=Path,required=True)
p.add_argument('--fixtures',type=Path,required=True)
a=p.parse_args()
with tempfile.TemporaryDirectory(prefix='dex-inherited-') as tmp:
    output=Path(tmp)/'fixtures'
    subprocess.run([sys.executable,str(a.generator),'--output',str(output)],check=True,timeout=30)
    expected={p.name for p in a.fixtures.iterdir() if p.is_file()}
    actual={p.name for p in output.iterdir() if p.is_file()}
    assert actual==expected
    for name in expected:assert (output/name).read_text(encoding='utf-8')==(a.fixtures/name).read_text(encoding='utf-8') if name.endswith('.json') else (output/name).read_bytes()==(a.fixtures/name).read_bytes(),name
    subprocess.run([sys.executable,str(a.oracle),str(output)],check=True,timeout=30)
print('PASS inherited fixture byte reproduction and independent oracle')
