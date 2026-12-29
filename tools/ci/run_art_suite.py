#!/usr/bin/env python3
# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Run the Java part of android_suite_v1.json on ART, with the native libraries of a built AAR.

    run_art_suite.py AAR OUT_DIR ABI [ABI ...]

Needs JAVA_HOME (JDK 17) and ANDROID_HOME, and one connected device or emulator, or ANDROID_SERIAL.
Only correctness is checked: an emulator may translate the ARM libraries, so its timings mean nothing.
"""
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from run_jni_host import ROOT, compile_tests, load_suite, report

PACKAGE = 'io.github.jichuo1.dexmeguviz.art'
SOURCES = ROOT / 'bindings/android/tests/art'
LIBRARIES = {'arm64-v8a': 'arm64', 'armeabi-v7a': 'arm'}
EXE = '.exe' if os.name == 'nt' else ''


def newest(directory, needed):
    found = [p for p in directory.iterdir() if (p / needed).is_file()]
    return max(found, key=lambda p: [int(n) for n in re.findall(r'\d+', p.name)])


def build(aar, out, suite, java):
    sdk = Path(os.environ['ANDROID_HOME'])
    tools = newest(sdk / 'build-tools', 'lib/d8.jar')
    platform = newest(sdk / 'platforms', 'android.jar') / 'android.jar'
    classes, jar = compile_tests(aar, out, [t for _, t, _ in suite], [SOURCES / 'SuiteRunner.java'], [platform])

    def run(*command):
        # D8 warns about Kotlin metadata at length, so output is shown only for a failure.
        done = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode:
            sys.exit(f'{Path(command[0]).name} failed ({done.returncode})\n' + done.stdout.decode('utf-8', 'replace')[-6000:])

    inputs = out / 'inputs.txt'
    inputs.write_text('\n'.join(str(p) for p in sorted(classes.rglob('*.class'))), encoding='utf-8')
    dex = out / 'dex'
    dex.mkdir()
    # ART ignores assert statements unless they are compiled in.
    run(java, '-cp', tools / 'lib/d8.jar', 'com.android.tools.r8.D8', '--debug', '--force-enable-assertions',
        '--min-api', '27', '--lib', platform, '--output', dex, jar, f'@{inputs}')
    base, aligned, apk = out / 'base.apk', out / 'aligned.apk', out / 'suite.apk'
    run(tools / f'aapt2{EXE}', 'link', '-o', base, '-I', platform, '--manifest', SOURCES / 'AndroidManifest.xml')
    with zipfile.ZipFile(base, 'a', zipfile.ZIP_DEFLATED) as target, zipfile.ZipFile(aar) as source:
        for path in sorted(dex.glob('*.dex')):
            target.write(path, path.name)
        for name in source.namelist():
            if name.startswith('jni/') and name.endswith('.so'):
                target.writestr('lib/' + name[4:], source.read(name))
        for name in sorted({f for _, t, needs in suite if not needs for f in t['fixtures']}):
            target.write(ROOT / name, 'assets/' + name)
    run(tools / f'zipalign{EXE}', '-f', '4', base, aligned)
    key = out / 'test.keystore'
    run(Path(java).with_name(f'keytool{EXE}'), '-genkeypair', '-keystore', key, '-storepass', 'android', '-keypass', 'android',
        '-alias', 'test', '-keyalg', 'RSA', '-validity', '30', '-dname', 'CN=DexMeguviz ART tests')
    run(java, '-jar', tools / 'lib/apksigner.jar', 'sign', '--ks', key, '--ks-pass', 'pass:android', '--out', apk, aligned)
    return sdk / f'platform-tools/adb{EXE}', apk


def main():
    aar, out = (Path(p).resolve() for p in sys.argv[1:3])
    abis = sys.argv[3:]
    if not abis or set(abis) - set(LIBRARIES):
        sys.exit(f'name at least one of {", ".join(LIBRARIES)}')
    suite = load_suite()
    adb, apk = build(aar, out, suite, str(Path(os.environ['JAVA_HOME']) / f'bin/java{EXE}'))

    def call(*command, timeout=600):
        return subprocess.run([str(adb), *(str(c) for c in command)], capture_output=True, text=True,
                              encoding='utf-8', errors='replace', timeout=timeout)

    supported = call('shell', 'getprop', 'ro.product.cpu.abilist').stdout.strip()
    print('device ABIs:', supported, flush=True)
    if set(abis) - set(supported.split(',')):
        sys.exit('the device cannot run every requested ABI')
    failures = 0
    try:
        for abi in abis:
            call('uninstall', PACKAGE)  # Installing over the old package may keep its ABI.
            installed = call('install', '--abi', abi, apk)
            if installed.returncode:
                sys.exit(f'install failed for {abi}: {installed.stdout}{installed.stderr}')
            lines, failed, ran, api = [], [], 0, '?'
            for name, test, needs in suite:
                if needs:
                    lines.append(f'- `{name}`: not run, fixture not distributed: {", ".join(needs)}')
                    continue
                ran += 1
                call('logcat', '-c')
                try:
                    output = call('shell', 'am', 'instrument', '-w', '-r', '-e', 'test', test['class'],
                                  '-e', 'fixtures', ':'.join(test['fixtures']), f'{PACKAGE}/.SuiteRunner').stdout
                except subprocess.TimeoutExpired:
                    call('shell', 'am', 'force-stop', PACKAGE)
                    output = 'timed out'
                api = (re.findall(r'^INSTRUMENTATION_RESULT: api=(\d+)', output, re.M) or [api])[0]
                passed = ('INSTRUMENTATION_CODE: -1' in output and 'PASS' in output
                          and re.search(rf'^INSTRUMENTATION_RESULT: libraries={LIBRARIES[abi]}\s*$', output, re.M) is not None)
                lines.append(f'- `{name}`: {"passed" if passed else "FAILED"}')
                if not passed:
                    failed.append(name)
                    crash = call('logcat', '-d', '-s', 'AndroidRuntime', 'DEBUG', 'art', 'libc').stdout
                    print(f'--- {name} ({abi})\n{output[-6000:]}\n{crash[-4000:]}', flush=True)
            report(f'{ran} of {len(suite)} tests run on ART API {api} with {abi} libraries, {len(failed)} failed', lines)
            failures += len(failed) or not ran
    finally:
        call('uninstall', PACKAGE)
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
