// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "source/sha256.hpp"
#include <algorithm>
#include <iostream>
#include <memory_resource>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using dexmeguviz::sha256;
namespace detail = dexmeguviz::sha256_detail;
size_t checks = 0;
void check(bool condition, const char* message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}
std::span<const uint8_t> view(std::string_view text) {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}
// Both the selected block function and the scalar one have to produce the digest.
void known(std::string_view text, std::string_view digest) {
    check(sha256(view(text)) == digest, "selected digest differs from the published vector");
    check(sha256(view(text), {}, detail::scalar) == digest, "scalar digest differs from the published vector");
}
}
int main() {
    try {
        // FIPS 180-4 example vectors.
        known("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        known("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        known("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        known(std::string(1000000, 'a'), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

        // Every padding shape, unaligned starts, and multi-block runs.
        std::vector<uint8_t> data(70001);
        uint32_t state = 1;
        for (auto& byte : data) { state = state * 1664525u + 1013904223u; byte = static_cast<uint8_t>(state >> 24); }
        for (size_t size = 0; size <= data.size(); size += size < 700 ? 1 : 997)
            for (size_t offset : {size_t{0}, size_t{1}, size_t{7}}) {
                if (size > data.size() - offset) continue;
                const auto input = std::span<const uint8_t>(data).subspan(offset, size);
                check(sha256(input) == sha256(input, {}, detail::scalar), "selected and scalar digests differ");
            }

        // The streaming form has to agree wherever the input is cut.
        for (size_t size = 0; size <= 200; ++size) {
            const auto input = std::span<const uint8_t>(data).first(size);
            const auto expected = sha256(input);
            for (size_t cut = 0; cut <= size; ++cut) {
                dexmeguviz::Sha256Stream stream;
                stream.update(input.data(), cut);
                stream.update(input.data() + cut, size - cut);
                check(stream.finish() == expected, "streamed digest depends on the cut");
            }
        }
        for (size_t size : {size_t{0}, size_t{55}, size_t{56}, size_t{63}, size_t{64}, size_t{65}, size_t{4096}, data.size()})
            for (size_t step : {size_t{1}, size_t{7}, size_t{55}, size_t{63}, size_t{64}, size_t{65}, size_t{1000}}) {
                const auto input = std::span<const uint8_t>(data).first(size);
                dexmeguviz::Sha256Stream stream;
                for (size_t at = 0; at < size; at += step) stream.update(input.data() + at, std::min(step, size - at));
                check(stream.finish() == sha256(input), "streamed digest differs");
            }

        std::pmr::monotonic_buffer_resource memory;
        const auto owned = sha256<std::pmr::string>(view("abc"), &memory);
        check(owned.get_allocator().resource() == &memory, "digest ignored the caller's memory resource");
        check(std::string_view(owned) == sha256(view("abc")), "PMR digest differs");
        std::cout << "sha256 checks=" << checks << " hardware=" << (detail::select() != detail::scalar) << "\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "sha256 test failed: " << error.what() << "\n";
        return 1;
    }
}
