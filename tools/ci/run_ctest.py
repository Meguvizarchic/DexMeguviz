#!/usr/bin/env python3
# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Run CTest, naming every test that cannot run because its fixture is not distributed.

    run_ctest.py BUILD_DIR [ctest arguments...]

Only fixtures listed as unavailable in tests/fixtures/rebuild.json may be absent.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tests/fixtures'


def main():
    build, extra = sys.argv[1], sys.argv[2:]
    plan = json.loads((FIXTURES / 'rebuild.json').read_text(encoding='utf-8'))
    lost = [n for n in plan['fixtures'] if not (FIXTURES / n).is_file()]
    if lost:
        sys.exit(f'{len(lost)} fixtures missing, run tools/ci/build_fixtures.py first: {lost[:3]}')
    absent = [n for n in plan['unavailable'] if not (FIXTURES / n).is_file()]
    ctest = ['ctest', '--test-dir', build, *extra]
    listing = json.loads(subprocess.run([*ctest, '--show-only=json-v1'], capture_output=True, check=True).stdout)
    skipped = {}
    for test in listing['tests']:
        command = ' '.join(test.get('command', [])).replace('\\', '/')
        needs = [n for n in absent if 'tests/fixtures/' + n in command]
        if needs:
            skipped[test['name']] = needs
    lines = [f'{len(listing["tests"])} tests selected, {len(skipped)} not run (fixture not distributed)']
    lines += [f'- `{name}`: {", ".join(needs)}' for name, needs in sorted(skipped.items())]
    print('\n'.join(lines), flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summary.write('\n'.join(lines) + '\n')
    if len(skipped) == len(listing['tests']):
        sys.exit('no test left to run')
    if skipped:
        ctest += ['-E', '^(' + '|'.join(sorted(skipped)) + ')$']
    sys.exit(subprocess.run([*ctest, '--output-on-failure', '--no-tests=error']).returncode)


if __name__ == '__main__':
    main()
