# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Do not persist environment-option values printed by Java launchers."""
import re

_BANNER=re.compile(rb'(?:NOTE:\s*)?Picked up (?:JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS)\s*:',re.I)
def redact_launcher(data):
    if isinstance(data,str):return redact_launcher(data.encode('utf-8')).decode('utf-8')
    return b''.join(b'[Java launcher environment options redacted]\n' if _BANNER.search(line) else line for line in data.splitlines(keepends=True))
