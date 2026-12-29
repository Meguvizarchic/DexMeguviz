// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
/* Bytes of scratch memory for one call, aligned like max_align_t. */
size_t dmg_strict_inflate_state_size(void);
/* 1 when the raw DEFLATE stream was decoded and fills out exactly. 0 says nothing about the
 * stream: it may be valid but outside what this decoder takes. out may then be partly written. */
int dmg_strict_inflate(void* state, const void* in, size_t in_size, void* out, size_t out_size);
#ifdef __cplusplus
}
#endif
