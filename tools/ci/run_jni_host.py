#!/usr/bin/env python3
# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Run the Java part of android_suite_v1.json against a built AAR and a host JNI library.

    run_jni_host.py AAR JNI_DIR OUT_DIR

Tests whose fixture is listed as unavailable in tests/fixtures/rebuild.json are named and not run.
"""
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    aar, native, out = (Path(p).resolve() for p in sys.argv[1:4])
    tests = json.loads((ROOT / 'bindings/android/tools/android_suite_v1.json').read_text(encoding='utf-8'))['java']
    unavailable = json.loads((ROOT / 'tests/fixtures/rebuild.json').read_text(encoding='utf-8'))['unavailable']
    absent = {'tests/fixtures/' + n for n in unavailable if not (ROOT / 'tests/fixtures' / n).is_file()}
    lost = sorted({f for t in tests for f in t['fixtures'] if f not in absent and not (ROOT / f).is_file()})
    if lost:
        sys.exit(f'{len(lost)} fixtures missing, run tools/ci/build_fixtures.py first: {lost[:3]}')
    home = os.environ.get('JAVA_HOME')
    java, javac = (str(Path(home) / 'bin' / n) if home else n for n in ('java', 'javac'))
    classes, temp = out / 'classes', out / 'tmp'
    classes.mkdir(parents=True)
    temp.mkdir()
    jar = out / 'classes.jar'
    with zipfile.ZipFile(aar) as archive:
        jar.write_bytes(archive.read('classes.jar'))
    subprocess.run([javac, '--release', '17', '-encoding', 'UTF-8', '-cp', str(jar), '-d', str(classes),
                    *(str(ROOT / t['source']) for t in tests)], check=True)
    lines, failed, ran = [], [], 0
    for test in tests:
        name = test['class'].rsplit('.', 1)[-1]
        needs = [f for f in test['fixtures'] if f in absent]
        if needs:
            lines.append(f'- `{name}`: not run, fixture not distributed: {", ".join(needs)}')
            continue
        ran += 1
        command = [java, '-ea', '-Xcheck:jni', f'-Djava.io.tmpdir={temp}', f'-Djava.library.path={native}',
                   '-cp', os.pathsep.join((str(classes), str(jar))), test['class'], *(str(ROOT / f) for f in test['fixtures'])]
        try:
            result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=600)
            passed, output = result.returncode == 0 and 'PASS' in result.stdout, result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            passed, output = False, 'timed out'
        lines.append(f'- `{name}`: {"passed" if passed else "FAILED"}')
        if not passed:
            failed.append(name)
            print(f'--- {name}\n{output[-6000:]}', flush=True)
    lines.insert(0, f'{ran} of {len(tests)} JNI host tests run, {len(failed)} failed')
    print('\n'.join(lines), flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summary.write('\n'.join(lines) + '\n')
    sys.exit(1 if failed or not ran else 0)


if __name__ == '__main__':
    main()
