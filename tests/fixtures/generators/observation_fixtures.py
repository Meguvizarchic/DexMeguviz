# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""APK fixtures for the method observation and unified snapshot host tests.

base.apk and copy.apk are the same bytes and also hold fixture/Target.class, so that they serve as
the class path of the test. Initializing that class sets a system property the test looks for.
unified.apk holds a caller, its class and the superclass that declares the field.
"""
import argparse
import struct
import zipfile
from pathlib import Path

from method_ref_classification import build


def target_class():
    pool = []

    def add(entry):
        if entry not in pool:
            pool.append(entry)
        return pool.index(entry) + 1

    def utf(text):
        return add(b'\x01' + struct.pack('>H', len(text)) + text.encode('ascii'))

    def ref(tag, *items):
        return add(bytes((tag,)) + struct.pack(f'>{len(items)}H', *items))

    this, parent = ref(7, utf('fixture/Target')), ref(7, utf('java/lang/Object'))
    key, value = ref(8, utf('dmg.observation.initialized')), ref(8, utf('yes'))
    descriptor = '(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;'
    set_property = ref(10, ref(7, utf('java/lang/System')), ref(12, utf('setProperty'), utf(descriptor)))
    initialize = bytes((0x12, key, 0x12, value, 0xb8)) + struct.pack('>H', set_property) + b'\x57\xb1'
    methods = b''
    for flags, name, kind, stack, local, code in ((8, '<clinit>', '()V', 2, 0, initialize),
                                                  (9, 'marker', '()I', 1, 0, b'\x04\xac'),
                                                  (1, 'other', '()I', 1, 1, b'\x05\xac')):
        methods += struct.pack('>HHHHHIHHI', flags, utf(name), utf(kind), 1, utf('Code'), 12 + len(code), stack, local, len(code))
        methods += code + bytes(4)
    return (struct.pack('>IHHH', 0xcafebabe, 0, 52, len(pool) + 1) + b''.join(pool) +
            struct.pack('>HHHHHH', 0x21, this, parent, 0, 0, 3) + methods + bytes(2))


def pack(path, entries):
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 0
            archive.writestr(info, data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    out = parser.parse_args().out
    fields = Path(__file__).resolve().parents[1] / 'generated/field-declaration-q08'
    chain = [(fields / f'{name}.dex').read_bytes() for name in ('object', 'child', 'parent')]
    out.mkdir()
    dex = build('Lfixture/Target;', 'marker', 'I', [], extra_native=[('other', 'I', [], 0x101)])
    for name in ('base', 'copy'):
        pack(out / f'{name}.apk', [('classes.dex', dex), ('fixture/Target.class', target_class())])
    pack(out / 'unified.apk', zip(('classes.dex', 'classes2.dex', 'classes3.dex'), chain))
