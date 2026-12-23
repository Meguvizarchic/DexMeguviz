// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
#include <cstdint>
#include <memory_resource>
#include <span>
#include <vector>
namespace dexmeguviz::dex041 {
struct Header {uint32_t offset,file_size,container_size;};
// Explicit experimental admission; byte offsets always use the physical span.
std::pmr::vector<Header> enumerate(std::span<const uint8_t> container,
    std::pmr::memory_resource* memory=std::pmr::get_default_resource(),uint32_t max_headers=64);
}
