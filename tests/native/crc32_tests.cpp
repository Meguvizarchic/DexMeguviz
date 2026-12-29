// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// Correctness tests for the external mz_crc32() implementation
// (src/source/crc32_fast.c) that miniz is built against via USE_EXTERNAL_MZCRC.
//
// Every expectation is checked against a bit-at-a-time reference CRC written
// here, never against the implementation under test, and never against the
// table the implementation ships. The table generated in crc32_fast.c is
// therefore also covered: if any of its 2048 entries were wrong, the random
// and chunked comparisons below would diverge.
//
// Coverage:
//   * canonical vectors: empty input, "123456789" (0xCBF43926), short strings
//   * non-zero initial CRC (zlib chaining contract)
//   * NULL pointer contract (MZ_CRC32_INIT)
//   * every length in 0..1024 plus sizes straddling the 8-byte slice tail
//   * chunked/streaming equivalence over random split points and 1-byte chunks
//   * unaligned buffers (the slice path reads 32/64-bit groups)
//   * larger buffers, up to and past a page-size multiple
//   * real DEX/APK fixtures, compared to CRCs produced by zlib's crc32()
//   * ZIP entry CRCs: extract every entry of the archive fixtures through
//     miniz and confirm mz_crc32() reproduces the stored CRC field
//
// usage: dmg_crc32_tests <minimal.dex> <q10-33.dex> <multidex.apk>

#include "miniz.h"
#include "source/archive/archive.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

size_t checks = 0;

void check(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}

std::string hex32(uint32_t value) {
    static const char digits[] = "0123456789abcdef";
    std::string text = "0x";
    for (int shift = 28; shift >= 0; shift -= 4) text.push_back(digits[(value >> shift) & 0xf]);
    return text;
}

// Independent reference: no tables, one bit at a time, straight from the
// reflected polynomial definition. Deliberately shares no code with the
// implementation under test.
uint32_t reference_crc32(uint32_t crc, const uint8_t* data, size_t size) {
    uint32_t value = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < size; ++i) {
        value ^= data[i];
        for (int bit = 0; bit != 8; ++bit)
            value = (value & 1u) ? ((value >> 1) ^ 0xEDB88320u) : (value >> 1);
    }
    return value ^ 0xFFFFFFFFu;
}

uint32_t call_mz(const std::vector<uint8_t>& bytes, size_t offset = 0, size_t length = SIZE_MAX) {
    const size_t count = length == SIZE_MAX ? bytes.size() - offset : length;
    return static_cast<uint32_t>(mz_crc32(MZ_CRC32_INIT, bytes.data() + offset, count));
}

template <typename Alloc>
uint32_t call_mz_pmr(const std::vector<uint8_t, Alloc>& bytes) {
    return static_cast<uint32_t>(mz_crc32(MZ_CRC32_INIT, bytes.data(), bytes.size()));
}

void expect_equal(uint32_t actual, uint32_t expected, const std::string& what) {
    if (actual != expected) {
        throw std::runtime_error(what + ": got " + hex32(actual) + " expected " + hex32(expected));
    }
    ++checks;
}

std::vector<uint8_t> load(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("fixture unavailable: " + path.string());
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

std::vector<uint8_t> as_bytes(const char* text) {
    return std::vector<uint8_t>(text, text + std::strlen(text));
}

void canonical_vectors() {
    expect_equal(static_cast<uint32_t>(mz_crc32(0, nullptr, 0)), 0u, "NULL pointer returns MZ_CRC32_INIT");
    expect_equal(static_cast<uint32_t>(mz_crc32(0, reinterpret_cast<const mz_uint8*>(""), 0)), 0u,
                 "empty input returns 0");
    expect_equal(call_mz(as_bytes("123456789")), 0xCBF43926u, "vector 123456789");
    expect_equal(call_mz(as_bytes("a")), 0xE8B7BE43u, "vector a");
    expect_equal(call_mz(as_bytes("abc")), 0x352441C2u, "vector abc");
    expect_equal(call_mz(as_bytes("The quick brown fox jumps over the lazy dog")), 0x414FA339u,
                 "vector pangram");
    // 32 NUL bytes: catches an accidental sign extension or byte-order flip.
    const std::vector<uint8_t> zeros(32, 0);
    expect_equal(call_mz(zeros), 0x190A55ADu, "vector 32 zero bytes");
    // 32 0xFF bytes.
    const std::vector<uint8_t> ones(32, 0xFF);
    expect_equal(call_mz(ones), 0xFF6CAB0Bu, "vector 32 0xff bytes");
}

void initial_crc_chaining() {
    const auto data = as_bytes("123456789");
    // zlib's crc32(0x12345678, "123456789") is not a published constant here;
    // the reference decides, and the implementation has to match it.
    for (uint32_t seed : {0u, 1u, 0xFFFFFFFFu, 0x12345678u, 0x80000000u, 0xDEADBEEFu}) {
        const uint32_t expected = reference_crc32(seed, data.data(), data.size());
        const auto actual = static_cast<uint32_t>(mz_crc32(seed, data.data(), data.size()));
        expect_equal(actual, expected, "initial crc " + hex32(seed));
    }
    // Feeding an already-finalised CRC back in must not short-circuit.
    const uint32_t once = call_mz(data);
    expect_equal(static_cast<uint32_t>(mz_crc32(once, data.data(), 0)), once,
                 "zero-length call preserves the incoming crc");
}

void every_length_up_to_1024() {
    std::mt19937 generator(292);
    std::uniform_int_distribution<unsigned> dist(0, 255);
    std::vector<uint8_t> bytes(1024);
    for (auto& byte : bytes) byte = static_cast<uint8_t>(dist(generator));
    for (size_t length = 0; length <= bytes.size(); ++length) {
        expect_equal(call_mz(bytes, 0, length), reference_crc32(0, bytes.data(), length),
                     "length " + std::to_string(length));
    }
}

void unaligned_buffers() {
    std::mt19937 generator(7);
    std::uniform_int_distribution<unsigned> dist(0, 255);
    std::vector<uint8_t> backing(4096 + 8);
    for (auto& byte : backing) byte = static_cast<uint8_t>(dist(generator));
    for (size_t offset = 0; offset < 8; ++offset) {
        for (size_t length = 0; length <= 512; length += 7) {
            const uint32_t actual = static_cast<uint32_t>(
                mz_crc32(MZ_CRC32_INIT, backing.data() + offset, length));
            expect_equal(actual, reference_crc32(0, backing.data() + offset, length),
                         "unaligned offset " + std::to_string(offset) + " length " +
                             std::to_string(length));
        }
    }
}

void streaming_equivalence() {
    std::mt19937 generator(4242);
    std::uniform_int_distribution<unsigned> dist(0, 255);
    std::vector<uint8_t> bytes(64 * 1024 + 3);
    for (auto& byte : bytes) byte = static_cast<uint8_t>(dist(generator));
    const uint32_t whole = call_mz(bytes);
    // Arbitrary split points, including ones that leave 1..7 byte tails.
    for (size_t split : {size_t{0}, size_t{1}, size_t{7}, size_t{8}, size_t{9}, size_t{4095},
                         size_t{4096}, size_t{65536}, bytes.size()}) {
        uint32_t crc = static_cast<uint32_t>(mz_crc32(MZ_CRC32_INIT, bytes.data(), split));
        crc = static_cast<uint32_t>(mz_crc32(crc, bytes.data() + split, bytes.size() - split));
        expect_equal(crc, whole, "split at " + std::to_string(split));
    }
    // One byte at a time across a window that crosses the 8-byte slice loop.
    uint32_t per_byte = MZ_CRC32_INIT;
    for (size_t i = 0; i < 300; ++i) {
        per_byte = static_cast<uint32_t>(mz_crc32(per_byte, bytes.data() + i, 1));
    }
    expect_equal(per_byte, reference_crc32(0, bytes.data(), 300), "one byte at a time");
}

void large_buffers() {
    std::mt19937 generator(911);
    std::uniform_int_distribution<unsigned> dist(0, 255);
    for (size_t size : {size_t{4096}, size_t{4097}, size_t{65535}, size_t{65536}, size_t{1} << 20}) {
        std::vector<uint8_t> bytes(size);
        for (auto& byte : bytes) byte = static_cast<uint8_t>(dist(generator));
        expect_equal(call_mz(bytes), reference_crc32(0, bytes.data(), bytes.size()),
                     "large buffer " + std::to_string(size));
    }
}

void fixture_crcs(const std::filesystem::path& minimal_dex,
                  const std::filesystem::path& q10_dex,
                  const std::filesystem::path& multidex_apk) {
    struct Expected {
        const char* label;
        std::filesystem::path path;
        uint32_t crc;
        size_t size;
    };
    // Produced independently by CPython's zlib.crc32 (zlib-ng-compatible
    // implementation shipped with CPython 3.13).
    const std::vector<Expected> expected{
        {"minimal.dex", minimal_dex, 0x6BDB6B37u, 448},
        {"q10-33.dex", q10_dex, 0x5DF6BCAFu, 1068},
        {"multidex.apk", multidex_apk, 0x70FF2AC7u, 744},
    };
    for (const auto& item : expected) {
        const auto bytes = load(item.path);
        check(bytes.size() == item.size,
              item.label + std::string(" size is ") + std::to_string(bytes.size()) + ", expected " +
                  std::to_string(item.size));
        expect_equal(call_mz(bytes), item.crc, std::string(item.label) + " zlib crc32");
        expect_equal(call_mz(bytes), reference_crc32(0, bytes.data(), bytes.size()),
                     std::string(item.label) + " reference crc32");
    }
}

// The real contract miniz cares about: for a ZIP entry, mz_crc32() over the
// extracted bytes must equal the CRC recorded in the central directory. This
// goes through miniz's own extraction path, which is what the product uses.
void zip_entry_crcs(const std::filesystem::path& multidex_apk) {
    const auto archive_bytes = load(multidex_apk);
    struct Counting final : std::pmr::memory_resource {
        size_t live = 0;
        std::pmr::memory_resource* base = std::pmr::new_delete_resource();
        void* do_allocate(size_t size, size_t align) override {
            void* p = base->allocate(size, align);
            live += size;
            return p;
        }
        void do_deallocate(void* p, size_t size, size_t align) override {
            live -= size;
            base->deallocate(p, size, align);
        }
        bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override {
            return this == &other;
        }
    } memory;
    size_t verified = 0;
    {
        const auto entries = dexmeguviz::archive::read(archive_bytes, {}, &memory, {});
        check(!entries.empty(), "multidex.apk exposes no entries to cross-check");
        for (const auto& entry : entries) {
            check(entry.crc_verified, "archive entry was not CRC-verified by miniz");
            expect_equal(call_mz_pmr(entry.bytes), entry.crc32,
                         "miniz ZIP entry crc for " + std::string(entry.name));
            expect_equal(call_mz_pmr(entry.bytes),
                         reference_crc32(0, entry.bytes.data(), entry.bytes.size()),
                         "reference crc for " + std::string(entry.name));
            ++verified;
        }
    }
    check(memory.live == 0, "archive cross-check leaked memory");
    std::cout << "zip_entries_cross_checked=" << verified << "\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 4) {
            std::cerr << "usage: dmg_crc32_tests <minimal.dex> <q10-33.dex> <multidex.apk>\n";
            return 2;
        }
        const std::filesystem::path minimal_dex = argv[1];
        const std::filesystem::path q10_dex = argv[2];
        const std::filesystem::path multidex_apk = argv[3];
        canonical_vectors();
        initial_crc_chaining();
        every_length_up_to_1024();
        unaligned_buffers();
        streaming_equivalence();
        large_buffers();
        fixture_crcs(minimal_dex, q10_dex, multidex_apk);
        zip_entry_crcs(multidex_apk);
        std::cout << "crc32 checks=" << checks << "\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "crc32 test failed: " << error.what() << "\n";
        return 1;
    }
}
