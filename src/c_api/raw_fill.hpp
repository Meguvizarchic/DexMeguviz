// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
#include "dexmeguviz/dexmeguviz.h"
#include <cstddef>
#include <cstdint>

// Internal bridge: fills an owned, engine-accounted buffer synchronously.
// The callback must not retain its pointer or call back into the engine.
namespace dexmeguviz::runtime {
using RawFill = bool (*)(void*, uint8_t*, size_t);
dmg_status open_android_raw_filled(dmg_engine*, uint64_t, const char*, RawFill, void*, dmg_snapshot**, dmg_error*) noexcept;
}
