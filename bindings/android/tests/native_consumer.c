// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "dexmeguviz/dexmeguviz.h"

int main(void) {
    dmg_engine* engine = 0;
    dmg_error error = {0};
    if (dmg_abi_version() != DMG_ABI_VERSION) return 1;
    if (dmg_engine_create(0, &engine, &error) != DMG_OK || !engine) return 2;
    dmg_engine_release(engine);
    return 0;
}
