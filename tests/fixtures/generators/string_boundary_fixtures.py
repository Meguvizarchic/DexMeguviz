# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Write the string-boundary fixtures checked by tests/sql/verify_string_fixture.py.

Each one is the generate_dex.py image with its source-file name replaced.
"""
from pathlib import Path
import argparse

CASES = {
    'feff': '\ufeffleading',
    'fffe': '\ufffeleading',
    'high': '\ud800leading',
    'low': '\udfffleading',
    'endnul': 'tail\0',
    'long': 'x' * 2048,
}

p = argparse.ArgumentParser()
p.add_argument('--out', type=Path, required=True)
out = p.parse_args().out
out.mkdir(parents=True)
generator = Path(__file__).with_name('generate_dex.py')
source = generator.read_text(encoding='utf-8')
assert source.count('"Example.java"') == 2
for name, value in CASES.items():
    namespace = {'__name__': 'string_boundary', '__file__': str(generator)}
    exec(compile(source.replace('"Example.java"', ascii(value)), str(generator), 'exec'), namespace)
    (out / (name + '.dex')).write_bytes(namespace['build_dex']('035')[0])
