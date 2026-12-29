# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Write the two reverse-join fixtures checked by tests/integration/reverse_target_join_oracle.py."""
from pathlib import Path
import argparse

import reverse_fixture_base
import reverse_join_poly_generator

p = argparse.ArgumentParser()
p.add_argument('--out', type=Path, required=True)
out = p.parse_args().out
out.mkdir(parents=True)
target = ('Lfixture/Target;', 'sink', 'V', [])
(out / 'reverse-join-poly-two-proto.dex').write_bytes(reverse_join_poly_generator.build(
    'Lfixture/Poly;', 'caller', 'V', [], targets=[target, target], extra_native=[('other', 'I', [], 0x109)], static=True))
(out / 'reverse-join-multi-caller.dex').write_bytes(reverse_fixture_base.build(
    'Lfixture/Multi;', 'first', 'V', [], targets=[target],
    extra_bodies=[('second', 'V', [], [], [target, target], 9)], static=True))
