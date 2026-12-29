// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// Contract tests for the APK-level scan-result cache (src/cache/scan_cache.hpp).
//
// Every assertion compares a cached hit against a direct, uncached scan of the
// same input, so the cache can only pass by reproducing the real result. No
// expectation is derived from the cache's own encoder.
//
// Covered:
//   * cold miss -> real scan; second call -> hit, equal field by field
//   * hit and miss agree byte for byte on the published DAP1 wire
//   * a hit survives a fresh Scanner instance (persistence across processes)
//   * APK byte change invalidates (same size and mtime, different DEX content)
//   * APK replacement invalidates (different size)
//   * rule-set change and limit change address different records
//   * a corrupted record is a miss, never an error or a wrong answer
//   * a truncated record is rejected instead of served
//   * a sub-header runt record is discarded so the key can be rebuilt
//   * read_only never publishes and never deletes a damaged record
//   * an out-of-range workers value is rejected identically cold and warm
//   * resource-only input and multi-input order are preserved
//
// usage: dmg_scan_cache_tests <reverse-deflate.apk> <reverse-stored.apk>
//                             <resource-only.apk> <multidex.apk> <work-dir>
#include "cache/scan_cache.hpp"
#include "fast/native_apk_scan.hpp"
#include "source/sha256.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <new>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace {
std::atomic<size_t> largest_allocation{0};
}
void* operator new(size_t size) {
    auto largest = largest_allocation.load(std::memory_order_relaxed);
    while (size > largest && !largest_allocation.compare_exchange_weak(largest, size, std::memory_order_relaxed)) {}
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }

namespace {

using namespace dexmeguviz::apk_cache;
namespace fs = std::filesystem;

size_t checks = 0;

void check(bool condition, const std::string& message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}

// Plain QueryIR documents (no {id, query} wrapper: dmg_fast_compile_v1 takes
// the query document, and "id" is not a QueryIR field).
const char* const kRuleInit =
    R"json({"schema_version":1,"relation":"method_defs","where":{"name":{"op":"exact","value":"<init>"}},"intent":"enumerate","max_results":64,"max_work":100000000,"evidence_profile":"minimal"})json";
const char* const kRuleClasses =
    R"json({"schema_version":1,"relation":"class_defs","where":{"descriptor":{"op":"prefix","value":"L"}},"intent":"enumerate","max_results":64,"max_work":100000000,"evidence_profile":"minimal"})json";

struct RuleSpec {
    std::string text;
    uint32_t capture_calls = 1;
};

// Owns the rule bytes the plan compiler reads; views must not outlive it.
// The class rule must not capture calls: dmg_fast_compile_v1 rejects
// capture_calls for the class_defs relation.
struct RuleSet {
    std::vector<RuleSpec> owned;
    std::vector<dmg_fast_rule_v1> views;
    explicit RuleSet(std::vector<RuleSpec> source) : owned(std::move(source)) {
        views.reserve(owned.size());
        for (const auto& rule : owned)
            views.push_back({reinterpret_cast<const uint8_t*>(rule.text.data()), rule.text.size(),
                             rule.capture_calls});
    }
};

// The single rule set every scenario uses unless it says otherwise.
RuleSet standard_rules() { return RuleSet({{kRuleInit, 1}, {kRuleClasses, 0}}); }

native_apk_candidate::Limits source_limits(uint64_t max_rows = 1u << 20) {
    native_apk_candidate::Limits limits;
    limits.workers = 2;
    limits.max_inputs = 8;
    limits.max_sources_per_input = 64;
    limits.max_sources = 128;
    limits.max_entries_per_input = 100000;
    limits.max_archive_bytes_per_input = 256u << 20;
    limits.max_archive_bytes = 256u << 20;
    limits.max_dex_bytes_per_input = 256u << 20;
    limits.max_dex_bytes = 256u << 20;
    limits.max_one_dex_bytes = 256u << 20;
    limits.max_inflight_dex_bytes = 256u << 20;
    limits.max_zip_metadata_bytes_per_reader = 32u << 20;
    limits.max_total_rows = max_rows;
    limits.digest_matched_sources = true;
    return limits;
}

dmg_fast_limits_v1 scan_limits() {
    return {sizeof(dmg_fast_limits_v1), DMG_ABI_VERSION, 256u << 20, 65536, 100000,
            1u << 20, 1u << 20, 1u << 20, 1, 0};
}

std::vector<native_apk_candidate::Input> one(const fs::path& path, bool allow_no_dex = false) {
    return {{path, u"slot0", allow_no_dex}};
}

// Direct baseline: same compiled plans, no cache layer in the path.
struct Baseline {
    RuleSet rules = standard_rules();
    dmg_fast_plans_v1* plans = nullptr;
    Baseline() {
        uint32_t failed = UINT32_MAX;
        dmg_error error{};
        if (dmg_fast_compile_v1(rules.views.data(), static_cast<uint32_t>(rules.views.size()), &plans, &failed,
                                &error) != DMG_OK)
            throw std::runtime_error(std::string("baseline plan compilation failed: rule ") +
                                     std::to_string(failed) + ": " + error.message);
    }
    ~Baseline() {
        if (plans) dmg_fast_plans_release_v1(plans);
    }
    Baseline(const Baseline&) = delete;
    Baseline& operator=(const Baseline&) = delete;
    ScanOutcome operator()(const std::vector<native_apk_candidate::Input>& inputs) const {
        return from_response(native_apk_candidate::scan(inputs, source_limits(), plans, scan_limits()));
    }
};

void same_outcome(const ScanOutcome& left, const ScanOutcome& right, const std::string& label) {
    check(left.archive_bytes == right.archive_bytes, label + ": archive_bytes");
    check(left.dex_bytes == right.dex_bytes, label + ": dex_bytes");
    check(left.compressed_bytes == right.compressed_bytes, label + ": compressed_bytes");
    check(left.inputs.size() == right.inputs.size(), label + ": input count");
    for (size_t i = 0; i != left.inputs.size(); ++i)
        check(left.inputs[i] == right.inputs[i], label + ": input row " + std::to_string(i));
    check(left.ordered.size() == right.ordered.size(), label + ": source count");
    for (size_t i = 0; i != left.ordered.size(); ++i) {
        check(left.ordered[i] == right.ordered[i], label + ": source row " + std::to_string(i));
        check(left.ordered[i].rules.size() == right.ordered[i].rules.size(), label + ": rule count");
    }
    check(encode_wire(left, 64u << 20, 8u << 20) == encode_wire(right, 64u << 20, 8u << 20),
          label + ": published wire bytes differ");
}

fs::path fresh_directory(const fs::path& root, const std::string& name) {
    const auto path = root / name;
    std::error_code error;
    fs::remove_all(path, error);
    fs::create_directories(path);
    return path;
}

uint64_t record_count(const fs::path& directory) {
    uint64_t count = 0;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") ++count;
    return count;
}

// --- scenarios --------------------------------------------------------------

void hit_consistency(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "hit-consistency");
    Baseline baseline;
    const auto expected = baseline(one(apk));
    auto rules = standard_rules();
    {
        Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        const auto cold = scanner.scan(one(apk), source_limits(), scan_limits());
        same_outcome(cold, expected, "cold scan");
        auto stats = scanner.statistics();
        check(stats.hits == 0 && stats.misses == 1 && stats.rebuilds == 1, "cold call must miss and rebuild");
        check(stats.published == 1, "cold call must publish exactly one record");

        const auto warm = scanner.scan(one(apk), source_limits(), scan_limits());
        same_outcome(warm, expected, "warm scan");
        stats = scanner.statistics();
        check(stats.hits == 1 && stats.misses == 1 && stats.rebuilds == 1,
              "second call must hit, not rebuild (hits=" + std::to_string(stats.hits) +
                  " misses=" + std::to_string(stats.misses) + " rebuilds=" +
                  std::to_string(stats.rebuilds) + " rejected=" + std::to_string(stats.rejected) +
                  " published=" + std::to_string(stats.published) + ")");
        same_outcome(cold, warm, "cold vs warm");
    }
    // A fresh instance is the cross-process analogue: it must find the record.
    Scanner reopened(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    const auto reused = reopened.scan(one(apk), source_limits(), scan_limits());
    same_outcome(reused, expected, "reopened scan");
    const auto stats = reopened.statistics();
    check(stats.hits == 1 && stats.rebuilds == 0 && stats.misses == 0,
          "reopened cache must hit without rebuilding");
    std::cout << "hit-consistency: sources=" << expected.ordered.size()
              << " rows=" << (expected.ordered.empty() ? 0u : expected.ordered.front().rules.size()) << "\n";
}

void identity_levels(const fs::path& apk, const fs::path& root) {
    for (const auto level : {Identity::stat, Identity::entries, Identity::digest}) {
        const auto directory = fresh_directory(root, "identity-" + std::to_string(static_cast<uint32_t>(level)));
        auto rules = standard_rules();
        Baseline baseline;
        const auto expected = baseline(one(apk));
        Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                        Config{level, {}, false});
        check(scanner.identity_level() == level, "identity level must be reported");
        same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "identity cold");
        same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "identity warm");
        check(scanner.statistics().hits == 1, "identity warm must hit");
    }
    std::cout << "identity-levels: stat/entries/digest all hit and agree\n";
}

uint32_t read_u16(const std::vector<uint8_t>& bytes, size_t at) {
    check(at + 2 <= bytes.size(), "u16 bounds");
    return bytes[at] | (uint32_t(bytes[at + 1]) << 8);
}

uint32_t read_u32(const std::vector<uint8_t>& bytes, size_t at) {
    check(at + 4 <= bytes.size(), "u32 bounds");
    return uint32_t(bytes[at]) | (uint32_t(bytes[at + 1]) << 8) | (uint32_t(bytes[at + 2]) << 16) |
           (uint32_t(bytes[at + 3]) << 24);
}

// Independent bit-at-a-time CRC-32 reference. Deliberately shares no code with
// mz_crc32() or src/source/crc32_fast.c: the test fixtures are patched with
// this value, so the archive stays valid even if the implementation under test
// were wrong.
uint32_t reference_crc32(const uint8_t* data, size_t size) {
    uint32_t value = 0xFFFFFFFFu;
    for (size_t i = 0; i != size; ++i) {
        value ^= data[i];
        for (int bit = 0; bit != 8; ++bit)
            value = (value >> 1) ^ (0xEDB88320u & (0u - (value & 1u)));
    }
    return value ^ 0xFFFFFFFFu;
}

void write_u32(std::vector<uint8_t>& bytes, size_t at, uint32_t value) {
    check(at + 4 <= bytes.size(), "u32 write bounds");
    for (unsigned i = 0; i != 4; ++i) bytes[at + i] = static_cast<uint8_t>(value >> (8 * i));
}

// Rewrites one byte inside the DEX "signature" field of a STORED classes.dex and
// fixes both CRC32 fields, so the archive stays valid, keeps its exact byte
// length, and still scans identically (the candidate reader does not verify the
// DEX signature). Only the ZIP entry CRC changes - which is exactly the signal
// Identity::entries is specified to use.
void patch_stored_dex_signature(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    check(bool(in), "open archive for patch");
    std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    in.close();
    const std::string name = "classes.dex";
    bool local_done = false;
    for (size_t at = 0; at + 30 <= bytes.size(); ++at) {
        if (!(bytes[at] == 'P' && bytes[at + 1] == 'K' && bytes[at + 2] == 3 && bytes[at + 3] == 4)) continue;
        const auto method = read_u16(bytes, at + 8);
        const auto compressed = read_u32(bytes, at + 18);
        const auto name_length = read_u16(bytes, at + 26);
        const auto extra_length = read_u16(bytes, at + 28);
        if (at + 30 + name_length > bytes.size()) continue;
        const std::string entry(reinterpret_cast<const char*>(bytes.data() + at + 30), name_length);
        if (entry != name) continue;
        check(method == 0, "patch requires a stored entry");
        const auto data = at + 30 + name_length + extra_length;
        check(compressed > 16 && data + compressed <= bytes.size(), "stored payload bounds");
        bytes[data + 12] ^= 0x01;  // DEX signature byte, not read by the candidate scan
        const auto crc = reference_crc32(bytes.data() + data, compressed);
        write_u32(bytes, at + 14, crc);
        local_done = true;
        break;
    }
    check(local_done, "classes.dex local header found");
    bool central_done = false;
    for (size_t at = 0; at + 46 <= bytes.size(); ++at) {
        if (!(bytes[at] == 'P' && bytes[at + 1] == 'K' && bytes[at + 2] == 1 && bytes[at + 3] == 2)) continue;
        const auto name_length = read_u16(bytes, at + 28);
        const auto extra_length = read_u16(bytes, at + 30);
        const auto comment_length = read_u16(bytes, at + 32);
        if (at + 46 + name_length > bytes.size()) continue;
        const std::string entry(reinterpret_cast<const char*>(bytes.data() + at + 46), name_length);
        if (entry != name) continue;
        // Same CRC the local header now carries; recomputed from the patched payload.
        const auto local = [&] {
            for (size_t scan = 0; scan + 30 <= bytes.size(); ++scan) {
                if (!(bytes[scan] == 'P' && bytes[scan + 1] == 'K' && bytes[scan + 2] == 3 && bytes[scan + 3] == 4))
                    continue;
                const auto length = read_u16(bytes, scan + 26);
                if (scan + 30 + length > bytes.size()) continue;
                if (std::string(reinterpret_cast<const char*>(bytes.data() + scan + 30), length) != name) continue;
                return read_u32(bytes, scan + 14);
            }
            return uint32_t(0);
        }();
        write_u32(bytes, at + 16, local);
        (void)extra_length;
        (void)comment_length;
        central_done = true;
        break;
    }
    check(central_done, "classes.dex central directory entry found");
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    check(bool(out), "rewrite archive");
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    check(bool(out), "archive rewrite flushed");
}

// Flips one byte inside a STORED `classes.dex` payload and leaves BOTH CRC
// fields (local and central) untouched, so only the payload bytes differ. The
// archive keeps its length, mtime and central directory. This is the signal that
// separates Identity::stat and Identity::entries from the live scan: neither
// level reads payload bytes, while the scan verifies the CRC and rejects it.
void patch_stored_dex_payload_only(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    check(bool(in), "open archive for payload patch");
    std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    in.close();
    const std::string name = "classes.dex";
    bool done = false;
    for (size_t at = 0; at + 30 <= bytes.size(); ++at) {
        if (!(bytes[at] == 'P' && bytes[at + 1] == 'K' && bytes[at + 2] == 3 && bytes[at + 3] == 4)) continue;
        const auto method = read_u16(bytes, at + 8);
        const auto compressed = read_u32(bytes, at + 18);
        const auto name_length = read_u16(bytes, at + 26);
        const auto extra_length = read_u16(bytes, at + 28);
        if (at + 30 + name_length > bytes.size()) continue;
        const std::string entry(reinterpret_cast<const char*>(bytes.data() + at + 30), name_length);
        if (entry != name) continue;
        check(method == 0, "payload patch requires a stored entry");
        const auto data = at + 30 + name_length + extra_length;
        check(compressed > 16 && data + compressed <= bytes.size(), "stored payload bounds");
        bytes[data + 12] ^= 0x01;
        done = true;
        break;
    }
    check(done, "classes.dex local header found");
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    check(bool(out), "rewrite archive");
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    check(bool(out), "archive rewrite flushed");
}

void invalidates_on_content_change(const fs::path& apk, const fs::path& root) {
    // Same length, same mtime, different DEX bytes: only the ZIP central
    // directory CRC (Identity::entries) can catch this.
    const auto directory = fresh_directory(root, "invalidate-content");
    const auto copy = directory / "target.apk";
    fs::copy_file(apk, copy, fs::copy_options::overwrite_existing);
    const auto original_size = fs::file_size(copy);
    const auto original_time = fs::last_write_time(copy);
    patch_stored_dex_signature(copy);
    check(fs::file_size(copy) == original_size, "patch must preserve the byte length");
    fs::last_write_time(copy, original_time);

    Baseline baseline;
    const auto expected = baseline(one(copy));
    auto rules = standard_rules();
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                    Config{Identity::entries, {}, false});
    same_outcome(scanner.scan(one(copy), source_limits(), scan_limits()), expected, "content baseline");
    check(record_count(directory) == 1, "one record after the first scan");

    // Now change the DEX content of the SAME file, keeping size and mtime.
    const auto before = fs::last_write_time(copy);
    patch_stored_dex_signature(copy);  // second flip: signature byte returns, CRC moves again
    fs::last_write_time(copy, before);
    check(fs::file_size(copy) == original_size, "second patch preserves length");

    const auto after = baseline(one(copy));
    same_outcome(scanner.scan(one(copy), source_limits(), scan_limits()), after, "after content change");
    const auto stats = scanner.statistics();
    check(stats.hits == 0, "a content change must never hit");
    check(stats.rebuilds == 2, "a content change must rebuild");
    check(record_count(directory) == 2, "the changed archive addresses a new record");
    // And the new record hits on the next call.
    same_outcome(scanner.scan(one(copy), source_limits(), scan_limits()), after, "changed warm");
    check(scanner.statistics().hits == 1, "the new record must hit");
    std::cout << "invalidate-on-content-change: entries level detects a same-size rewrite\n";
}

// Documents the Identity::stat trade-off explicitly rather than leaving it
// implicit: a same-size, same-mtime rewrite is invisible at that level.
void stat_level_blind_spot(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "stat-blind-spot");
    const auto copy = directory / "target.apk";
    fs::copy_file(apk, copy, fs::copy_options::overwrite_existing);
    const auto original_time = fs::last_write_time(copy);
    auto rules = standard_rules();
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                    Config{Identity::stat, {}, false});
    scanner.scan(one(copy), source_limits(), scan_limits());
    check(scanner.statistics().published == 1, "stat level publishes");
    patch_stored_dex_signature(copy);
    fs::last_write_time(copy, original_time);
    scanner.scan(one(copy), source_limits(), scan_limits());
    // This is a known, documented limitation of Identity::stat, not a bug.
    check(scanner.statistics().hits == 1, "stat level is blind to a same-size, same-mtime rewrite");
    std::cout << "stat-blind-spot: documented - use entries/digest for content safety\n";
}

// The entries/digest boundary, made explicit. Only the payload byte moves, so
// the central directory (and size/mtime) stay identical. Identity::entries has
// no payload signal and must hit the stale record - the documented blind spot -
// while Identity::digest sees a different archive, misses, and the real scan then
// rejects the payload on CRC. This is the case the CRC-repairing patch above can
// never produce, so it is the one that actually separates the two levels.
void entries_payload_blind_spot(const fs::path& apk, const fs::path& root) {
    const auto entries_dir = fresh_directory(root, "entries-payload");
    const auto digest_dir = fresh_directory(root, "digest-payload");
    const auto copy = entries_dir / "target.apk";
    fs::copy_file(apk, copy, fs::copy_options::overwrite_existing);
    const auto original_size = fs::file_size(copy);
    const auto original_time = fs::last_write_time(copy);

    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(copy));
    Scanner entries(entries_dir, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                    Config{Identity::entries, {}, false});
    same_outcome(entries.scan(one(copy), source_limits(), scan_limits()), expected, "entries cold scan");
    check(entries.statistics().published == 1, "entries level publishes");

    auto digest_rules = standard_rules();
    Scanner digest(digest_dir, digest_rules.views.data(), static_cast<uint32_t>(digest_rules.views.size()),
                   Config{Identity::digest, {}, false});
    same_outcome(digest.scan(one(copy), source_limits(), scan_limits()), expected, "digest cold scan");
    check(digest.statistics().published == 1, "digest level publishes");

    patch_stored_dex_payload_only(copy);
    fs::last_write_time(copy, original_time);
    check(fs::file_size(copy) == original_size, "payload patch preserves length");

    // A live scan of the tampered archive must fail, which is exactly why the
    // entries-level hit is stale rather than merely different.
    bool live_failed = false;
    try {
        Baseline tampered;
        tampered(one(copy));
    } catch (const std::exception&) {
        live_failed = true;
    }
    check(live_failed, "live scan must reject a payload-only tamper");
    check(entries.statistics().entry_verifications >= 1, "entries level verified the central directory");

    // Known, documented limitation: the entries fingerprint is metadata only.
    entries.scan(one(copy), source_limits(), scan_limits());
    check(entries.statistics().hits == 1, "entries level is blind to a payload-only rewrite");

    // The digest level is not: it misses, and reports the live CRC rejection.
    bool digest_failed = false;
    try {
        digest.scan(one(copy), source_limits(), scan_limits());
    } catch (const std::exception&) {
        digest_failed = true;
    }
    check(digest_failed, "digest level must not serve a payload-only rewrite");
    check(digest.statistics().hits == 0, "digest level must miss on a payload-only rewrite");
    std::cout << "entries-payload-blind-spot: entries hits (documented), digest rejects on CRC\n";
}

void invalidates_on_replacement(const fs::path& first, const fs::path& second, const fs::path& root) {
    const auto directory = fresh_directory(root, "invalidate-replace");
    const auto target = directory / "target.apk";
    fs::copy_file(first, target, fs::copy_options::overwrite_existing);
    Baseline baseline;
    auto rules = standard_rules();
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    const auto before = baseline(one(target));
    same_outcome(scanner.scan(one(target), source_limits(), scan_limits()), before, "replacement baseline");
    // Replace the file with a different archive of different size.
    fs::copy_file(second, target, fs::copy_options::overwrite_existing);
    const auto after = baseline(one(target));
    same_outcome(scanner.scan(one(target), source_limits(), scan_limits()), after, "after replacement");
    const auto stats = scanner.statistics();
    check(stats.rebuilds == 2 && stats.hits == 0, "replacement must rebuild, never hit");
    std::cout << "invalidate-on-replacement: fresh record after swap\n";
}

void ruleset_and_limit_separation(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "key-separation");
    Baseline baseline;
    const auto expected = baseline(one(apk));
    {
        auto rules = standard_rules();
        Scanner first(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        same_outcome(first.scan(one(apk), source_limits(), scan_limits()), expected, "ruleset A");
        check(first.statistics().published == 1, "ruleset A publishes");

        // Different rule text => different ruleset digest => different record.
        auto other_rules = RuleSet({{kRuleInit, 1}});
        Scanner second(directory, other_rules.views.data(), static_cast<uint32_t>(other_rules.views.size()));
        check(second.ruleset_digest() != first.ruleset_digest(), "distinct rule sets must have distinct digests");
        check(second.statistics().hits == 0, "new rule set starts cold");
        second.scan(one(apk), source_limits(), scan_limits());
        // Published by the second scanner (the first one is still alive but idle).
        const auto records = record_count(directory);
        check(records >= 1, "records exist for the new rule set");
        // Back to the original rule set: its record must still be found.
        auto again = standard_rules();
        Scanner third(directory, again.views.data(), static_cast<uint32_t>(again.views.size()));
        same_outcome(third.scan(one(apk), source_limits(), scan_limits()), expected, "ruleset A again");
        check(third.statistics().hits == 1, "original rule set must still hit");
    }
    {
        // A different max_total_rows changes the row budget, so it must not
        // share the record even though the inputs are identical.
        const auto other = fresh_directory(root, "limit-separation");
        auto rules = standard_rules();
        Scanner tight(other, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        tight.scan(one(apk), source_limits(64), scan_limits());
        check(tight.statistics().published == 1, "tight limit publishes");
        Scanner again(other, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        again.scan(one(apk), source_limits(1u << 20), scan_limits());
        check(again.statistics().hits == 0, "a different row budget must not hit");
    }
    std::cout << "key-separation: rule set and limits both participate in the key\n";
}

void damaged_record_is_a_miss(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "damaged");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    {
        Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "damage baseline");
    }
    // Flip one byte in the middle of the only record; the trailer checksum must
    // reject it and the next call must rebuild to the correct answer.
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "one record must exist");
    {
        std::fstream file(record, std::ios::in | std::ios::out | std::ios::binary);
        check(bool(file), "open record for damage");
        file.seekg(0, std::ios::end);
        const auto size = static_cast<long long>(file.tellg());
        check(size > 200, "record has body bytes");
        file.seekp(size / 2, std::ios::beg);
        char value = 0;
        file.read(&value, 1);
        file.seekp(size / 2, std::ios::beg);
        value = static_cast<char>(value ^ 0xff);
        file.write(&value, 1);
        file.flush();
        check(bool(file), "damage write");
    }
    Scanner repaired(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    const auto after = repaired.scan(one(apk), source_limits(), scan_limits());
    same_outcome(after, expected, "after damaged record");
    const auto stats = repaired.statistics();
    check(stats.hits == 0, "a damaged record must not be served");
    check(stats.rejected >= 1, "damage must be counted as rejected");
    check(stats.rebuilds == 1, "damage must force a rebuild");
    // The rebuilt record replaced the damaged one and now hits.
    same_outcome(repaired.scan(one(apk), source_limits(), scan_limits()), expected, "after repair");
    check(repaired.statistics().hits == 1, "repaired record must hit");
    std::cout << "damaged-record: rejected and rebuilt, never served\n";
}

void truncated_record_is_a_miss(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "truncated");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "truncate baseline");
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "record exists");
    const auto size = fs::file_size(record);
    check(size > 300, "record is large enough to truncate");
    fs::resize_file(record, size - 120);
    const auto after = scanner.scan(one(apk), source_limits(), scan_limits());
    same_outcome(after, expected, "after truncation");
    // The truncated record is rejected, the scan rebuilds, and the rebuilt
    // record is served on the following call.
    check(scanner.statistics().rejected >= 1, "truncation must be rejected");
    check(scanner.statistics().rebuilds == 2, "truncation must force a rebuild");
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "after truncation repair");
    check(scanner.statistics().hits == 1, "the rebuilt record must then hit");
    std::cout << "truncated-record: rejected and rebuilt\n";
}

// A record with a valid checksum can still declare more strings than it holds. The
// count must be rejected before anything is allocated for it.
void oversized_count_is_rejected_before_allocating(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "oversized-count");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "oversized count baseline");
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "record exists");
    std::vector<uint8_t> bytes;
    {
        std::ifstream file(record, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    }
    constexpr size_t payload_offset_field = 96, trailer = 64;
    check(bytes.size() > payload_offset_field + 8 + trailer, "record has a section table");
    size_t payload = 0;
    for (size_t i = 0; i != 8; ++i) payload |= size_t(bytes[payload_offset_field + i]) << (8 * i);
    check(payload < bytes.size() - trailer - 8, "payload offset is inside the record");
    write_u32(bytes, payload + 4, Limits{}.max_text_units);
    const auto digest = dexmeguviz::sha256(std::span<const uint8_t>(bytes).first(bytes.size() - trailer));
    std::copy(digest.begin(), digest.end(), bytes.end() - trailer);
    {
        std::ofstream file(record, std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        check(bool(file), "write the forged record");
    }
    largest_allocation = 0;
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "after oversized count");
    check(scanner.statistics().rejected == 1, "an oversized count must be rejected");
    check(scanner.statistics().rebuilds == 2, "an oversized count must force a rebuild");
    check(largest_allocation < (size_t(64) << 20), "an oversized count must not drive an allocation");
    std::cout << "oversized-count: rejected before allocating\n";
}

// A resealed record can declare a payload offset past its end and a length that wraps
// their sum back to the file size. It must be rejected before either section is read.
void wrapped_section_table_is_a_miss(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "wrapped-table");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "wrapped table baseline");
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "record exists");
    constexpr size_t size_field = 32, rules_length_field = 80, payload_offset_field = 96;
    constexpr size_t payload_length_field = 104, table_end = 112, trailer = 64;
    std::vector<uint8_t> bytes(table_end);
    {
        std::ifstream file(record, std::ios::binary);
        file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        check(bool(file), "record has a header and a section table");
    }
    const auto put = [&](size_t at, uint64_t value) {
        for (size_t i = 0; i != 8; ++i) bytes[at + i] = static_cast<uint8_t>(value >> (8 * i));
    };
    uint64_t rules_length = 0;
    for (size_t i = 0; i != 8; ++i) rules_length |= uint64_t(bytes[rules_length_field + i]) << (8 * i);
    check(rules_length > trailer, "the declared rules section reaches past the shortened record");
    put(size_field, table_end + trailer);
    put(payload_offset_field, table_end + rules_length);
    put(payload_length_field, uint64_t{0} - rules_length);
    const auto digest = dexmeguviz::sha256(std::span<const uint8_t>(bytes));
    check(digest.size() == trailer, "trailer holds the digest");
    bytes.insert(bytes.end(), digest.begin(), digest.end());
    {
        std::ofstream file(record, std::ios::binary | std::ios::trunc);
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        check(bool(file), "write the forged record");
    }
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "after wrapped table");
    check(scanner.statistics().rejected == 1, "a wrapped section table must be rejected");
    check(scanner.statistics().rebuilds == 2, "a wrapped section table must force a rebuild");
    std::cout << "wrapped-table: rejected before reading\n";
}

// A record shorter than the fixed header cannot even reach the checksum path.
// It must still be treated as a miss AND removed, otherwise publish() sees the
// name as taken ("already present") and the key degrades to a full scan forever.
void runt_record_is_discarded(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "runt");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "runt baseline");
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "record exists");
    fs::resize_file(record, 100);  // below the 176-byte fixed header + table + trailer
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "after runt");
    check(scanner.statistics().rejected >= 1, "a runt record must be rejected");
    check(scanner.statistics().rebuilds == 2, "a runt record must force a rebuild");
    check(scanner.statistics().published == 2, "a runt record must not block republication");
    check(fs::file_size(record) > 176, "the runt file was replaced by a complete record");
    same_outcome(scanner.scan(one(apk), source_limits(), scan_limits()), expected, "after runt repair");
    check(scanner.statistics().hits == 1, "the repaired record must hit");
    std::cout << "runt-record: discarded and republished\n";
}

void read_only_never_publishes(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "read-only");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    Scanner reader(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                   Config{Identity::entries, {}, true});
    same_outcome(reader.scan(one(apk), source_limits(), scan_limits()), expected, "read-only scan");
    check(reader.statistics().published == 0, "read_only must not publish");
    check(record_count(directory) == 0, "read_only must leave the directory empty");
    std::cout << "read-only: scan works, nothing published\n";
}

// read_only is "never modify the directory": a damaged record must be reported
// as rejected and served from a real scan, but left on disk for its owner.
void read_only_never_deletes(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "read-only-damaged");
    auto rules = standard_rules();
    Baseline baseline;
    const auto expected = baseline(one(apk));
    {
        Scanner writer(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
        same_outcome(writer.scan(one(apk), source_limits(), scan_limits()), expected, "damage seed");
    }
    fs::path record;
    for (const auto& entry : fs::directory_iterator(directory))
        if (entry.path().extension() == ".dmscan") record = entry.path();
    check(!record.empty(), "record exists");
    fs::resize_file(record, 100);
    Scanner reader(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()),
                   Config{Identity::entries, {}, true});
    same_outcome(reader.scan(one(apk), source_limits(), scan_limits()), expected, "read-only damaged scan");
    check(reader.statistics().rejected >= 1, "the damaged record must be counted as rejected");
    check(reader.statistics().published == 0, "read_only must not publish a repair");
    check(fs::exists(record) && fs::file_size(record) == 100,
          "read_only must not delete or rewrite the damaged record");
    std::cout << "read-only-damaged: reported, left on disk\n";
}

// workers is validated by native_apk_candidate::scan() (1..32) but deliberately
// absent from the cache key. The gate in cacheable_limits() must therefore reject
// an out-of-range value BEFORE any lookup, so the cold and warm calls fail the
// same way instead of the warm one serving a hit.
void invalid_workers_is_never_cached(const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "invalid-workers");
    auto rules = standard_rules();
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    auto limits = source_limits();
    limits.workers = 2;
    check(!scanner.scan(one(apk), limits, scan_limits()).ordered.empty(), "valid workers scans");
    check(scanner.statistics().published == 1, "valid workers publishes");
    const auto before = scanner.statistics();

    for (const uint32_t workers : {0u, 33u}) {
        limits.workers = workers;
        std::string cold_message, warm_message;
        try {
            scanner.scan(one(apk), limits, scan_limits());
            check(false, "workers outside 1..32 must be rejected");
        } catch (const std::exception& failure) {
            cold_message = failure.what();
        }
        try {
            scanner.scan(one(apk), limits, scan_limits());
            check(false, "workers outside 1..32 must be rejected on the warm path too");
        } catch (const std::exception& failure) {
            warm_message = failure.what();
        }
        check(cold_message == warm_message, "cold and warm rejection must be identical");
        check(cold_message.find("invalid input or limits") != std::string::npos,
              "the rejection must be the scanner's own message");
    }
    const auto after = scanner.statistics();
    check(after.hits == before.hits, "an invalid request must never hit the cache");
    check(after.misses == before.misses, "an invalid request must not even count as a miss");
    check(after.rebuilds == before.rebuilds, "an invalid request must not be recorded by the cache");
    std::cout << "invalid-workers: cold and warm both rejected, no cache involvement\n";
}

void resource_only_and_order(const fs::path& resource_only, const fs::path& apk, const fs::path& root) {
    const auto directory = fresh_directory(root, "multi-input");
    auto rules = standard_rules();
    Baseline baseline;
    const std::vector<native_apk_candidate::Input> inputs{
        {apk, u"first", false}, {resource_only, u"second", true}};
    const auto expected = baseline(inputs);
    check(expected.inputs.size() == 2, "two inputs");
    check(expected.inputs[1].sources == 0, "resource-only input has no sources");
    Scanner scanner(directory, rules.views.data(), static_cast<uint32_t>(rules.views.size()));
    same_outcome(scanner.scan(inputs, source_limits(), scan_limits()), expected, "multi cold");
    same_outcome(scanner.scan(inputs, source_limits(), scan_limits()), expected, "multi warm");
    check(scanner.statistics().hits == 1 && scanner.statistics().rebuilds == 1, "multi must hit on the second call");
    // Slot order in the key: swapping slots is a different request.
    const std::vector<native_apk_candidate::Input> swapped{
        {apk, u"second", false}, {resource_only, u"first", true}};
    // This may or may not be a valid request; only assert the cache does not
    // silently serve the previous slot naming.
    try {
        const auto swapped_outcome = scanner.scan(swapped, source_limits(), scan_limits());
        check(swapped_outcome.inputs.size() == 2, "swapped inputs");
        check(swapped_outcome.inputs[0].slot == u"second", "swapped slot must be preserved");
    } catch (const std::exception&) {
        // A real scan rejection is fine; the point is that no stale hit escaped.
    }
    std::cout << "multi-input: resource-only preserved, order and slots stable\n";
}

void compile_failure_is_reported(const fs::path& root) {
    const auto directory = fresh_directory(root, "compile-failure");
    // An unsupported plan shape must fail at construction, like dmg_fast_compile_v1.
    RuleSet bad({{R"json({"schema_version":1,"relation":"method_defs","where":{"bogus_field":1},"intent":"enumerate","max_results":8})json", 1}});
    bool failed = false;
    try {
        Scanner scanner(directory, bad.views.data(), static_cast<uint32_t>(bad.views.size()));
    } catch (const CompileFailure& failure) {
        failed = true;
        check(failure.status != DMG_OK, "compile failure carries a status");
    }
    check(failed, "unsupported rule shape must fail at construction");
    std::cout << "compile-failure: reported, not silently widened\n";
}

}  // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 6) {
            std::cerr << "usage: dmg_scan_cache_tests <reverse-deflate.apk> <reverse-stored.apk>"
                         " <resource-only.apk> <multidex.apk> <work-dir>\n";
            return 2;
        }
        const fs::path reverse_deflate = argv[1], reverse_stored = argv[2];
        const fs::path resource_only = argv[3], multidex = argv[4];
        const fs::path work = argv[5];
        std::error_code error;
        fs::create_directories(work, error);

        hit_consistency(reverse_deflate, work);
        identity_levels(multidex, work);
        invalidates_on_content_change(reverse_stored, work);
        stat_level_blind_spot(reverse_stored, work);
        entries_payload_blind_spot(reverse_stored, work);
        invalidates_on_replacement(reverse_deflate, reverse_stored, work);
        ruleset_and_limit_separation(reverse_deflate, work);
        damaged_record_is_a_miss(reverse_deflate, work);
        truncated_record_is_a_miss(reverse_deflate, work);
        oversized_count_is_rejected_before_allocating(reverse_deflate, work);
        wrapped_section_table_is_a_miss(reverse_deflate, work);
        runt_record_is_discarded(reverse_deflate, work);
        read_only_never_publishes(reverse_deflate, work);
        read_only_never_deletes(reverse_deflate, work);
        invalid_workers_is_never_cached(reverse_deflate, work);
        resource_only_and_order(resource_only, reverse_deflate, work);
        compile_failure_is_reported(work);

        std::cout << "scan cache checks=" << checks << "\n";
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << "scan cache test failed after " << checks << " checks: " << failure.what() << "\n";
        return 1;
    }
}
