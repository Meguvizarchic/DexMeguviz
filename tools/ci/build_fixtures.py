#!/usr/bin/env python3
# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Rebuild the binary fixtures that are not distributed with the public copy.

Every output is checked against the SHA-256 in tests/fixtures/rebuild.json.
Existing files are verified and never overwritten.
"""
import hashlib
import json
import runpy
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tests/fixtures'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_generator(script, arguments):
    # ZipInfo records the build platform; the pinned archives use the value 0.
    original = zipfile.ZipInfo.__init__

    def initialize(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.create_system = 0

    zipfile.ZipInfo.__init__ = initialize
    sys.argv = [script, *arguments]
    sys.path[0] = str(Path(script).resolve().parent)
    runpy.run_path(script, run_name='__main__')


def build(recipe, expected, scratch):
    """Run one recipe; return the outputs still missing and the last error line."""
    target = scratch / 'out'
    arguments = [str(target) if a == 'OUT' else a for a in recipe['arguments']]
    result = subprocess.run([sys.executable, '-B', __file__, '--run', str(FIXTURES / recipe['script']), *arguments],
                            cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=300)
    produced = [target] if target.is_file() else [p for p in target.rglob('*') if p.is_file()] if target.is_dir() else []
    by_hash = {digest(p): p for p in produced}
    missing = []
    for name in recipe['outputs']:
        path = FIXTURES / name
        if path.is_file():
            continue
        source = by_hash.get(expected[name])
        if source is None:
            missing.append(name)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.read_bytes())
    error = (result.stderr.strip().splitlines() or [''])[-1] if result.returncode else ''
    return missing, error


def main():
    plan = json.loads((FIXTURES / 'rebuild.json').read_text(encoding='utf-8'))
    expected = plan['fixtures']
    changed = [n for n, h in expected.items() if (FIXTURES / n).is_file() and digest(FIXTURES / n) != h]
    if changed:
        sys.exit('existing fixtures differ from rebuild.json: ' + ', '.join(changed))
    present = sum((FIXTURES / n).is_file() for n in expected)
    pending = [r for r in plan['recipes'] if any(not (FIXTURES / n).is_file() for n in r['outputs'])]
    # Some generators read fixtures made by others, so repeat while there is progress.
    while pending:
        failed = []
        for recipe in pending:
            with tempfile.TemporaryDirectory() as scratch:
                missing, error = build(recipe, expected, Path(scratch))
            if missing:
                failed.append((recipe, missing, error))
        if len(failed) == len(pending):
            for recipe, missing, error in failed:
                print(recipe['script'], 'missing', len(missing), missing[:3], error, file=sys.stderr)
            sys.exit(1)
        pending = [recipe for recipe, _, _ in failed]
    print(f'fixtures verified: {len(expected)} ({len(expected) - present} rebuilt), '
          f'not reproducible here: {len(plan["unavailable"])}')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--run']:
        run_generator(sys.argv[2], sys.argv[3:])
    else:
        main()
