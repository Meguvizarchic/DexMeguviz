// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "source/archive/archive.hpp"
#include "miniz.h"
#if defined(DMG_INFLATE_LIBDEFLATE)
#include "source/archive/strict_inflate.h"
#endif
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace ar = dexmeguviz::archive;
namespace {
size_t checks = 0;
void check(bool condition, const char* message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}
std::vector<uint8_t> load(const std::filesystem::path& file) {
    std::ifstream stream(file, std::ios::binary);
    if (!stream) throw std::runtime_error("fixture unavailable");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
class Tracker : public std::pmr::memory_resource {
public:
    uint64_t live = 0, peak = 0, limit = 16 * 1024 * 1024;
    size_t attempts = 0, fail_at = static_cast<size_t>(-1);
    std::map<void*, std::pair<size_t,size_t>> blocks;
private:
    std::mutex mutex;
    void* do_allocate(size_t size, size_t align) override {
        std::lock_guard lock(mutex);
        const auto attempt = attempts++;
        if (attempt == fail_at || size > limit-live) throw std::bad_alloc();
        void* pointer = std::pmr::new_delete_resource()->allocate(size, align);
        blocks.emplace(pointer, std::pair{size, align});
        live += size; peak = std::max(peak, live);
        return pointer;
    }
    void do_deallocate(void* pointer, size_t size, size_t align) override {
        std::lock_guard lock(mutex);
        const auto found = blocks.find(pointer);
        if (found == blocks.end() || found->second != std::pair{size, align}) std::terminate();
        blocks.erase(found); live -= size;
        std::pmr::new_delete_resource()->deallocate(pointer, size, align);
    }
    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override { return this == &other; }
};
template<class Function>
void fails(ar::Status expected, Function action) {
    bool failed = false;
    try { action(); }
    catch (const ar::Error& error) { failed = true; check(error.status == expected, "unexpected archive failure status"); }
    check(failed, "expected archive failure was accepted");
}
struct Cancellation { std::atomic<size_t> calls = 0; size_t cancel_at = 0; };
bool cancel(void* raw) noexcept {
    auto& value = *static_cast<Cancellation*>(raw);
    return value.calls++ >= value.cancel_at;
}
// Everything a caller can observe, as text.
std::string outcome(std::span<const uint8_t> bytes, size_t workers, Tracker& memory, ar::Limits limits = {}, ar::Cancel stop = {}) {
    limits.workers = workers;
    std::string text;
    try {
        const auto entries = ar::read(bytes, limits, &memory, stop);
        for (const auto& entry : entries) {
            text += std::to_string(entry.index) + '|' + std::string(entry.name) + '|' + std::to_string(entry.crc32) + '|' +
                std::to_string(entry.crc_verified) + std::to_string(entry.header_consistency_verified) + std::to_string(entry.zip64) + '|';
            text.append(entry.bytes.begin(), entry.bytes.end());
        }
    } catch (const ar::Error& error) {
        text = "error " + std::to_string(static_cast<int>(error.status)) + ' ' + std::to_string(error.offset) + ' ' + error.message;
    }
    check(memory.live == 0 && memory.blocks.empty(), "extraction leaked");
    return text;
}
struct Bits {
    std::vector<uint8_t> bytes;
    size_t count = 0;
    void text(std::string_view bits) {
        for (const char bit : bits) {
            if (count%8 == 0) bytes.push_back(0);
            bytes.back() = static_cast<uint8_t>(bytes.back() | ((bit == '1' ? 1u : 0u) << (count++%8)));
        }
    }
    void number(size_t value, int width) { for (int bit = 0; bit < width; ++bit) text((value >> bit)&1 ? "1" : "0"); }
};
// One final dynamic block with code lengths of 0, 1 and 2, including codes that no compressor writes.
std::vector<uint8_t> dynamic_block(std::vector<uint8_t> lengths, const std::vector<uint8_t>& offsets, std::string_view body) {
    Bits out;
    out.text("1"); out.number(2, 2);
    out.number(lengths.size()-257, 5); out.number(offsets.size()-1, 5); out.number(14, 4);
    for (const int symbol : {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1})
        out.number(symbol <= 2 || symbol == 18 ? 2 : 0, 3);
    lengths.insert(lengths.end(), offsets.begin(), offsets.end());
    for (size_t at = 0; at < lengths.size();) {
        size_t zeros = 0;
        while (zeros < 138 && at+zeros < lengths.size() && lengths[at+zeros] == 0) ++zeros;
        if (zeros >= 11) { out.text("11"); out.number(zeros-11, 7); at += zeros; }
        else { const auto length = lengths[at++]; out.text(length == 0 ? "00" : length == 1 ? "01" : "10"); }
    }
    out.text(body);
    return out.bytes;
}
std::vector<uint8_t> zip(const std::vector<uint8_t>& packed, const std::vector<uint8_t>& plain) {
    std::vector<uint8_t> out;
    const auto put = [&](size_t value, int size) { for (int byte = 0; byte < size; ++byte) out.push_back(static_cast<uint8_t>(value >> (8*byte))); };
    const auto facts = [&] {
        put(20, 2); put(0, 2); put(MZ_DEFLATED, 2); put(0, 4); put(mz_crc32(MZ_CRC32_INIT, plain.data(), plain.size()), 4);
        put(packed.size(), 4); put(plain.size(), 4); put(1, 2); put(0, 2);
    };
    put(0x04034B50, 4); facts(); out.push_back('a');
    out.insert(out.end(), packed.begin(), packed.end());
    const auto central = out.size();
    put(0x02014B50, 4); put(20, 2); facts(); put(0, 2); put(0, 2); put(0, 2); put(0, 4); put(0, 4); out.push_back('a');
    const auto size = out.size()-central;
    put(0x06054B50, 4); put(0, 4); put(1, 2); put(1, 2); put(size, 4); put(central, 4); put(0, 2);
    return out;
}
bool only_dex(void*, std::string_view name, uint32_t) noexcept {
    return name == "classes.dex" || name == "classes2.dex";
}
}
int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("usage: archive_tests FIXTURE_DIR MINIMAL_DEX");
        const std::filesystem::path root(argv[1]);
        const auto dex = load(argv[2]);
        for (const auto* fixture : {"stored.apk", "deflated.apk", "descriptor.apk", "local-zip64.apk", "zip64.apk", "zip64-descriptor.apk",
             "zipalign-padding-1.apk", "zipalign-padding-3.apk", "zipalign-padding-7.apk", "zipalign-after-extra.apk", "zipalign-after-zip64.apk"}) {
            Tracker memory;
            {
                const auto bytes = load(root / fixture);
                auto entries = ar::read(bytes, {}, &memory);
                check(entries.size() == 1, "one entry expected");
                check(entries[0].name == "classes.dex", "full filename mismatch");
                check(std::equal(entries[0].bytes.begin(), entries[0].bytes.end(), dex.begin(), dex.end()), "extracted bytes differ");
                check(entries[0].crc_verified && entries[0].header_consistency_verified, "verification flags not complete");
                check(memory.live > 0, "returned PMR data must remain accounted");
            }
            check(memory.live == 0 && memory.blocks.empty(), "successful extraction leaked");
        }
        {
            Tracker memory;
            {
                auto bytes = load(root / "multidex.apk");
                auto entries = ar::read(bytes, {}, &memory);
                check(entries.size() == 2 && entries[0].index == 0 && entries[1].index == 1, "multidex entry identity lost");
                auto moved = std::move(entries);
                bytes.clear();
                check(moved[0].bytes.size() == dex.size(), "output does not own bytes");
            }
            check(memory.live == 0, "multidex output leaked");
        }
        for (const auto* fixture : {"duplicate.apk", "duplicate-long.zip", "crc-mismatch.apk", "size-too-large.apk",
             "size-too-small.apk", "local-name-mismatch.apk", "embedded-nul.apk", "truncated.apk",
             "directory-offset-overflow.apk", "zip64-size-overflow.apk", "local-extra-nonzero-tail.apk", "central-extra-zero-tail.apk", "zip64-required-field-missing.apk"}) {
            Tracker memory;
            const auto bytes = load(root / fixture);
            fails(ar::Status::corrupt_input, [&] { (void)ar::read(bytes, {}, &memory); });
            check(memory.live == 0 && memory.blocks.empty(), "corrupt input leaked");
        }
        for (const auto* fixture : {"unsupported-method.apk", "encrypted.apk"}) {
            Tracker memory;
            const auto bytes = load(root / fixture);
            fails(ar::Status::unsupported, [&] { (void)ar::read(bytes, {}, &memory); });
            check(memory.live == 0, "unsupported input leaked");
        }
        {
            Tracker memory;
            {
                auto entries = ar::read(load(root / "long-name.zip"), {}, &memory);
                check(entries.size() == 2 && entries[0].name.size() == 607 && entries[1].name.size() == 608, "long full names truncated or falsely deduplicated");
                check(entries[0].bytes.size() == 4 && entries[1].bytes.size() == 8, "long-name payload mismatch");
            }
            check(memory.live == 0, "long names leaked");
        }
        {
            Tracker memory;
            {
                auto empty = ar::read(load(root / "empty.zip"), {}, &memory);
                check(empty.empty(), "empty archive mismatch");
                auto zero = ar::read(load(root / "zero-entry.zip"), {}, &memory);
                check(zero.size() == 1 && zero[0].bytes.empty() && zero[0].crc_verified, "empty entry did not verify");
            }
            check(memory.live == 0, "empty cases leaked");
        }
        const auto many = load(root / "many.apk");
        {
            Tracker memory;
            ar::Limits limits; limits.max_total_output_bytes = dex.size()*2;
            {
                auto selected = ar::read(many, limits, &memory, {}, {only_dex, nullptr});
                check(selected.size() == 2, "entry selection mismatch");
            }
            check(memory.live == 0, "selected result leaked");
        }
        for (int quota = 0; quota < 6; ++quota) {
            Tracker memory;
            ar::Limits limits;
            if (quota == 0) limits.max_archive_bytes = 1;
            if (quota == 1) limits.max_entries = 1;
            if (quota == 2) limits.max_central_directory_bytes = 1;
            if (quota == 3) limits.max_name_bytes = 2;
            if (quota == 4) limits.max_entry_output_bytes = dex.size()-1;
            if (quota == 5) limits.max_total_output_bytes = dex.size()*2;
            fails(ar::Status::budget_exceeded, [&] { (void)ar::read(many, limits, &memory); });
            check(memory.live == 0, "quota failure leaked");
        }
        size_t success_allocations = 0;
        {
            Tracker memory;
            { (void)ar::read(many, {}, &memory); success_allocations = memory.attempts; }
            check(memory.live == 0, "baseline allocation run leaked");
        }
        for (size_t fail = 0; fail < success_allocations; ++fail) {
            Tracker memory; memory.fail_at = fail;
            fails(ar::Status::budget_exceeded, [&] { (void)ar::read(many, {}, &memory); });
            check(memory.live == 0 && memory.blocks.empty(), "allocation failure leaked");
        }
        size_t checkpoints = 0;
        {
            Tracker memory;
            Cancellation state{0, static_cast<size_t>(-1)};
            { (void)ar::read(many, {}, &memory, {cancel, &state}); }
            checkpoints = state.calls;
            check(memory.live == 0, "cancellation baseline leaked");
        }
        for (size_t at = 0; at < checkpoints; ++at) {
            Tracker memory;
            Cancellation state{0, at};
            fails(ar::Status::cancelled, [&] { (void)ar::read(many, {}, &memory, {cancel, &state}); });
            check(memory.live == 0 && memory.blocks.empty(), "cancelled extraction leaked");
        }
        // Extraction on several threads gives the same entries and the same first error.
        // So does a cancellable read, which leaves every entry to miniz.
        const auto same = [](std::span<const uint8_t> bytes, const ar::Limits& limits = {}) {
            Tracker one, two, four, miniz;
            Cancellation never{0, static_cast<size_t>(-1)};
            const auto expected = outcome(bytes, 1, one, limits);
            check(outcome(bytes, 1, miniz, limits, {cancel, &never}) == expected, "the decoders disagree");
            check(outcome(bytes, 2, two, limits) == expected && outcome(bytes, 4, four, limits) == expected, "threads changed the outcome");
        };
        size_t files = 0;
        for (const auto& file : std::filesystem::directory_iterator(root)) {
            const auto type = file.path().extension();
            if (type != ".apk" && type != ".zip") continue;
            const auto bytes = load(file.path()); ++files;
            same(bytes);
            for (size_t quota = 0; quota < 4; ++quota) { ar::Limits limits; limits.max_total_output_bytes = dex.size()*quota; same(bytes, limits); }
        }
        check(files > 20, "archive fixtures missing");
        for (const auto* fixture : {"many.apk", "multidex.apk"}) {
            auto bytes = load(root / fixture);
            for (size_t at = 0; at < bytes.size(); at += 1+bytes.size()/200) {
                const auto old = bytes[at];
                bytes[at] = static_cast<uint8_t>(old ^ (1u << (at%8))); same(bytes);
                bytes[at] = old;
            }
        }
        {
            const auto lengths = [](size_t last) { std::vector<uint8_t> out(last+1); out['a'] = out[256] = 2; out[last] = 1; return out; };
            const std::vector<uint8_t> four(4, 'a'), longest(259, 'a');
            Bits fixed; fixed.text("110" "10010001" "0000000");
            const struct { std::vector<uint8_t> packed, plain; bool valid, at_once; const char* what; } streams[] = {
                {dynamic_block(lengths(257), {1, 1}, "100011"), four, true, true, "complete codes"},
                {fixed.bytes, {'a'}, true, false, "static block"},
                {dynamic_block(lengths(257), {1}, "100011"), four, true, false, "single offset code"},
                {dynamic_block(lengths(257), {1}, "100111"), four, false, false, "unassigned offset code"},
                {dynamic_block(lengths(286), {1, 1}, "100011"), longest, false, false, "reserved length symbol"}};
            for (const auto& stream : streams) {
                const auto bytes = zip(stream.packed, stream.plain);
                same(bytes);
                Tracker memory;
                if (stream.valid) check(ar::read(bytes, {}, &memory).at(0).bytes.size() == stream.plain.size(), stream.what);
                else fails(ar::Status::corrupt_input, [&] { (void)ar::read(bytes, {}, &memory); });
#if defined(DMG_INFLATE_LIBDEFLATE)
                std::vector<std::max_align_t> state(dmg_strict_inflate_state_size()/sizeof(std::max_align_t)+1);
                std::vector<uint8_t> plain(stream.plain.size()+1);
                const auto decode = [&](size_t size) { return dmg_strict_inflate(state.data(), stream.packed.data(), stream.packed.size(), plain.data(), size) != 0; };
                check(decode(stream.plain.size()) == stream.at_once, stream.what);
                check(!decode(stream.plain.size()-1) && !decode(stream.plain.size()+1), "wrong output size accepted");
#endif
            }
        }
        {
            Tracker baseline, count;
            const auto expected = outcome(many, 1, baseline);
            check(outcome(many, 4, count) == expected, "parallel baseline differs");
            for (int repeat = 0; repeat < 50; ++repeat) {
                Tracker memory; memory.limit = baseline.peak;
                check(outcome(many, 4, memory) == expected, "threads need more memory than the serial loop");
            }
            const auto stopped = [&](const std::string& got, ar::Status status) {
                return got == expected || got.starts_with("error " + std::to_string(static_cast<int>(status)) + ' ');
            };
            for (size_t fail = 0; fail < count.attempts; ++fail) {
                Tracker memory; memory.fail_at = fail;
                check(stopped(outcome(many, 4, memory), ar::Status::budget_exceeded), "allocation failure misreported");
            }
            for (size_t at = 0; at < checkpoints; ++at) {
                Tracker memory; Cancellation state{0, at};
                check(outcome(many, 4, memory, {}, {cancel, &state}).starts_with("error " + std::to_string(static_cast<int>(ar::Status::cancelled)) + ' '), "cancellation misreported");
            }
        }
        std::cout << "archive checks=" << checks << " allocation_fault_points=" << success_allocations
                  << " cancellation_points=" << checkpoints << "\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "archive test failed: " << error.what() << "\n";
        return 1;
    }
}
