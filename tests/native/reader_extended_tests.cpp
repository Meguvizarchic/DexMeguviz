// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "format/reader.hpp"
#include "format/checked_leb128.hpp"
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <limits>
#include <memory_resource>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

#define CHECK(condition) do { if (!(condition)) throw std::runtime_error("check failed at line " + std::to_string(__LINE__) + ": " #condition); } while (0)

class CountedResource final : public std::pmr::memory_resource {
public:
    size_t current = 0, peak = 0, allocations = 0;
    size_t limit = std::numeric_limits<size_t>::max();
private:
    void* do_allocate(size_t size, size_t alignment) override {
        if (size > limit - current) throw std::bad_alloc();
        auto* result = std::pmr::new_delete_resource()->allocate(size, alignment);
        current += size;
        peak = std::max(peak, current);
        ++allocations;
        return result;
    }
    void do_deallocate(void* pointer, size_t size, size_t alignment) override {
        current -= size;
        std::pmr::new_delete_resource()->deallocate(pointer, size, alignment);
    }
    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override { return this == &other; }
};

std::vector<uint8_t> load(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    CHECK(input.good());
    return {(std::istreambuf_iterator<char>(input)), {}};
}

template<typename Work> void corrupt(Work&& work) {
    bool rejected = false;
    try { work(); }
    catch (const dexmeguviz::ReadError& error) { CHECK(error.code == dexmeguviz::ReadCode::corrupt); rejected = true; }
    CHECK(rejected);
}

// The error for a container of two 041 headers and one more word, where the first header has one
// string ID at the given offset.
std::string container_error(uint32_t string_ids) {
    std::vector<uint8_t> bytes(244);
    const auto put = [&](size_t at, uint32_t value) { for (int i = 0; i < 4; ++i) bytes[at + i] = static_cast<uint8_t>(value >> (8 * i)); };
    for (const uint32_t header : {0u, 120u}) {
        const std::array<uint8_t, 8> magic{'d', 'e', 'x', '\n', '0', '4', '1', 0};
        std::copy(magic.begin(), magic.end(), bytes.begin() + header);
        put(header + 32, header ? 124 : 120); put(header + 36, 120); put(header + 40, 0x12345678);
        put(header + 112, 244); put(header + 116, header);
    }
    put(56, 1); put(60, string_ids);
    try { (void)dexmeguviz::read_metadata_041(bytes, 0); }
    catch (const dexmeguviz::ReadError& error) { return std::to_string(error.offset) + ' ' + error.what(); }
    return {};
}

// The error for a file after some of its values are changed, with spare bytes behind its end.
struct Change { size_t at; uint32_t value; int bytes = 4; };
std::string metadata_error(const std::filesystem::path& path, std::initializer_list<Change> changes, size_t spare = 0) {
    auto bytes = load(path);
    const auto size = bytes.size();
    for (const auto& change : changes) for (int i = 0; i < change.bytes; ++i) bytes.at(change.at + i) = static_cast<uint8_t>(change.value >> (8 * i));
    bytes.resize(size + spare);
    try { (void)dexmeguviz::read_metadata(std::span<const uint8_t>(bytes.data(), size)); }
    catch (const dexmeguviz::ReadError& error) { return std::to_string(error.offset) + ' ' + error.what(); }
    return {};
}

struct Rejected { std::filesystem::path path; std::initializer_list<Change> changes; const char* offset; size_t spare = 0; };
void check_range(const Rejected& test) {
    const auto error = metadata_error(test.path, test.changes, test.spare), expected = test.offset + std::string(" range exceeds the containing section");
    if (error != expected) throw std::runtime_error("expected " + expected + ", got " + error);
}

// Files that not every checkout has, so CTest names them on the command line.
void check_annotation_and_type_ranges(const std::filesystem::path& annotations, const std::filesystem::path& types) {
    check_range({annotations, {{1976, 9}}, "1708"});     // annotation set
    check_range({annotations, {{1632, 100}}, "1636"});   // its entries
    check_range({annotations, {{1988, 2}}, "1716"});     // annotation set reference list
    check_range({annotations, {{1708, 2}}, "1712"});     // its entries
    check_range({annotations, {{2000, 5}}, "1812"});     // annotations directory
    check_range({types, {{748, 3}}, "372"});             // type list
    std::cout << "PASS reader_ranges: 6 checks\n";
}

int main(int argc, char** argv) {
    try {
#ifdef _MSC_VER
        _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
        _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
        std::cout << std::unitbuf;
        if (argc == 3) { check_annotation_and_type_ranges(argv[1], argv[2]); return 0; }
        CHECK(argc == 2);
        size_t passed = 0;
        std::cout << "checking bounded SLEB32\n";
        struct SignedVector { std::vector<uint8_t> bytes; int32_t expected; };
        const std::vector<SignedVector> vectors{
            {{0}, 0}, {{0x7f}, -1}, {{0x3f}, 63}, {{0x40}, -64},
            {{0xc0, 0x00}, 64}, {{0xbf, 0x7f}, -65}, {{0x80, 0x01}, 128},
            {{0x80, 0x7f}, -128}, {{0x80, 0x00}, 0}, {{0xff, 0x7f}, -1},
            {{0xff, 0xff, 0xff, 0xff, 0x07}, std::numeric_limits<int32_t>::max()},
            {{0x80, 0x80, 0x80, 0x80, 0x78}, std::numeric_limits<int32_t>::min()},
        };
        for (const auto& test : vectors) {
            uint64_t cursor = 0;
            CHECK(dexmeguviz::detail::read_sleb32(test.bytes, cursor, test.bytes.size()) == test.expected);
            CHECK(cursor == test.bytes.size());
            ++passed;
        }
        for (const auto& bad : std::vector<std::vector<uint8_t>>{
            {}, {0x80}, {0x80, 0x80, 0x80, 0x80, 0x08},
            {0xff, 0xff, 0xff, 0xff, 0x77}, {0x80, 0x80, 0x80, 0x80, 0x80},
        }) {
            corrupt([&] { uint64_t cursor = 0; (void)dexmeguviz::detail::read_sleb32(bad, cursor, bad.size()); });
            ++passed;
        }
        const std::array<uint8_t, 2> bounded{0x80, 0};
        corrupt([&] { uint64_t cursor = 0; (void)dexmeguviz::detail::read_sleb32(bounded, cursor, 1); });
        corrupt([&] { uint64_t cursor = 3; (void)dexmeguviz::detail::read_sleb32(bounded, cursor, 2); });
        corrupt([&] { uint64_t cursor = 0; (void)dexmeguviz::detail::read_sleb32(bounded, cursor, 3); });
        passed += 3;
        const std::filesystem::path directory(argv[1]);
        const auto valid = load(directory / "shared-items.dex");
        std::cout << "checking metadata with default PMR disabled\n";
        CountedResource resource;
        auto* previous = std::pmr::set_default_resource(std::pmr::null_memory_resource());
        try {
            auto facts = dexmeguviz::read_metadata(valid, &resource);
            CHECK(facts.methods.size() == 4);
            CHECK(facts.methods.get_allocator().resource() == &resource);
            uint32_t shared_code = 0;
            unsigned shared_count = 0;
            for (const auto& method : facts.methods) {
                const auto& reference = facts.method_refs[method.method_index];
                CHECK(method.owner.data() == facts.strings[facts.types[reference.owner]].data());
                CHECK(method.name.data() == facts.strings[reference.name].data());
                CHECK(method.prototype.data() == facts.prototypes[reference.type].descriptor.data());
                CHECK(facts.strings[reference.name].get_allocator().resource() == &resource);
                CHECK(method.code_offset != 0);
                if (method.name == u"alpha" || method.name == u"beta" || method.name == u"wide") {
                    if (shared_code == 0) shared_code = method.code_offset;
                    CHECK(shared_code == method.code_offset);
                    ++shared_count;
                }
                if (method.name == u"wide") CHECK(method.prototype == u"(J)V");
                if (method.name == u"gamma") CHECK(method.prototype == u"()V");
            }
            CHECK(shared_count == 3);
            CHECK(resource.current != 0 && resource.allocations > 10);
        } catch (...) { std::pmr::set_default_resource(previous); throw; }
        std::pmr::set_default_resource(previous);
        CHECK(resource.current == 0);
        ++passed;
        std::cout << "checking code items far apart\n";
        {
            // The first item is 101 units long, so the second starts more than 128 bytes later.
            const auto bytes = load(directory / "distant-code-items.dex");
            const auto facts = dexmeguviz::read_metadata(bytes);
            uint32_t first = 0, second = 0;
            for (const auto& method : facts.methods) {
                const uint32_t units = method.name == u"gamma" ? 2 : 101;
                (units == 101 ? first : second) = method.code_offset;
                CHECK(method.code_end >= method.code_offset + 16 + units * 2);
            }
            CHECK(first != 0 && second > first + 128);
        }
        ++passed;
        CHECK(dexmeguviz::read_metadata(load(directory / "two-try-items.dex")).methods.size() == 4);
        ++passed;
        std::cout << "checking 041 data over another header\n";
        CHECK(container_error(120) == "120 041 data overlaps another logical header");
        CHECK(container_error(240) == "52 map is outside the data section");
        passed += 2;
        std::cout << "checking where ranges and orders are rejected\n";
        {
            const auto shared = directory / "shared-items.dex";
            check_range({shared, {{52, 872}}, "872", 64});            // the map, behind the end
            check_range({shared, {{108, 388}, {104, 480}}, "324"});   // a table named by the header
            check_range({shared, {{436, 100}}, "440"});               // type list entries
            check_range({shared, {{662, 100, 2}}, "676"});            // try items
            check_range({directory / ".." / "branch-facts/branch-facts.dex", {{412, 2}}, "312"});  // code item
            passed += 5;
            // Two string IDs naming the same text.
            CHECK(metadata_error(shared, {{116, 442}}) == "442 string IDs are not strictly ordered by UTF-16 units");
            ++passed;
        }
        std::cout << "checking malformed metadata\n";
        const std::array<const char*, 17> malformed{
            "type-list-interior", "type-list-count-low", "type-list-count-high",
            "code-interior", "code-count-low", "code-count-high", "incoming-mismatch",
            "registers-too-small", "empty-code", "handler-interior", "handler-address-oob",
            "catch-all-address-oob", "try-range-oob", "handlers-count-zero",
            "class-topology", "interface-topology", "handler-from-previous-code",
        };
        for (const auto* name : malformed) {
            std::cout << "  " << name << '\n';
            const auto bytes = load(directory / (std::string(name) + ".dex"));
            corrupt([&] { (void)dexmeguviz::read_metadata(bytes, &resource); });
            CHECK(resource.current == 0);
            ++passed;
        }
        resource.limit = 128;
        std::cout << "checking bounded PMR failure\n";
        bool exhausted = false;
        try { (void)dexmeguviz::read_metadata(valid, &resource); }
        catch (const std::bad_alloc&) { exhausted = true; }
        CHECK(exhausted && resource.current == 0);
        ++passed;
        std::cout << "PASS reader_extended: " << passed << " checks; PMR peak=" << resource.peak
                  << "; shared metadata/code references and numeric try/catch verified; opcodes/CFG not checked\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
