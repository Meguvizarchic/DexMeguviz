// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
// APK-level scan-result cache for the fast candidate path.
//
// This is an additive wrapper around native_apk_candidate::scan(). It never
// changes that function: a miss calls it unchanged, a hit returns the recorded
// outcome. Both paths produce the same owned model (ScanOutcome), which mirrors
// exactly the fields the JNI archive wire publishes, so a caller can either
// compare the model field by field or re-encode it with encode_wire().
//
// Cache key = APK identity (canonical path + size + mtime, optionally the DEX
// central-directory fingerprint or the whole-file SHA-256) + rule-set digest +
// the limits that can change which sources are accepted or shape the rows.
//
// Invalidation: the APK identity is recomputed on every lookup and compared
// with the stored identity; at Identity::entries the DEX entries recovered from
// the ZIP central directory (name ordinal, central index, CRC32, both sizes)
// must also match. Any divergence is a miss. Identity::entries therefore covers
// entry metadata only, not payload bytes: a rewrite that changes a DEFLATE
// stream in place while leaving the central directory (and size/mtime) intact
// is invisible here and hits the old record, whereas the live scan would reject
// it on CRC. See the Identity enum for the per-level guarantee, and use digest
// when the caller cannot assert the archive is immutable. There is no
// authenticated origin here: the directory is caller-chosen and its writers are
// trusted the same way PersistentFacts trusts them. Results are not a verifier
// and do not prove absence; rule status, unknown rows and limits stay in every
// rule.
#include "dexmeguviz/fast_query_v1.h"
#include "fast/native_apk_scan.hpp"
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace dexmeguviz::apk_cache {

// Cost/strength trade-off for APK change detection.
//   stat    - canonical path, size and mtime only. Cheapest; a rewrite that
//             preserves all three is not detected.
//   entries - stat plus the DEX entry tuples read from the ZIP central
//             directory (central index, ordinal, uncompressed size, compressed
//             size, CRC32). Detects any change to the DEX entry metadata - an
//             added, removed or reordered DEX, a different CRC or size - without
//             inflating. It does NOT read payload bytes: an in-place edit of a
//             compressed stream that leaves the central directory (and the
//             file's size and mtime) untouched still hits the old record.
//   digest  - stat plus the SHA-256 of the whole archive. Strongest; costs one
//             full read. Not authentication.
enum class Identity : uint32_t { stat = 0, entries = 1, digest = 2 };

struct Limits {
    uint64_t max_file_bytes = 64u << 20;        // one cached record
    uint64_t max_directory_bytes = 512u << 20;  // all records together
    uint32_t max_directory_entries = 4096;
    uint32_t max_inputs = 1024;
    uint32_t max_rules = 16;
    uint32_t max_rows = 1'048'576;
    uint32_t max_calls = 1'048'576;
    uint32_t max_text_units = 8u << 20;         // summed UTF-16 units
};

struct Config {
    Identity identity = Identity::entries;
    Limits limits{};
    // Verification only: never publish and never delete a record. A hit is
    // still served; a damaged record is reported as rejected and left in place.
    bool read_only = false;
};

struct Statistics {
    uint64_t hits = 0, misses = 0, rebuilds = 0, rejected = 0, published = 0;
    uint64_t write_failures = 0, bytes_read = 0, entry_verifications = 0, digest_bytes = 0;
};

struct CompileFailure : std::runtime_error {
    dmg_status status;
    uint32_t rule;
    dmg_error detail;
    CompileFailure(dmg_status s, uint32_t r, const dmg_error& d)
        : std::runtime_error("fast plan compilation failed"), status(s), rule(r), detail(d) {}
};

// Owned mirror of the published fast-scan wire fields. Text is UTF-16 like the
// wire; query ids and digest hex are ASCII.
struct CallRow {
    uint32_t pc = 0, target_ref = 0, extra_proto = 0, opcode = 0, reference_kind = 0;
    std::u16string owner, name, prototype, extra_prototype;
    bool operator==(const CallRow&) const = default;
};
struct MethodRow {
    uint32_t method_ref = 0, access_flags = 0, declaration_offset = 0, code_offset = 0;
    std::u16string owner, name, prototype;
    std::vector<CallRow> calls;
    bool operator==(const MethodRow&) const = default;
};
struct ClassRow {
    uint32_t local_index = 0, type_index = 0, definition_offset = 0, access_flags = 0;
    std::u16string descriptor;
    bool operator==(const ClassRow&) const = default;
};
struct RuleRow {
    uint32_t relation = 0, execution_status = 0, candidates_count = 0, unknown_rows = 0;
    uint32_t result_limit = 0, coverage = DMG_COVERAGE_PARTIAL, caller_asserted_exhaustive = 0;
    uint64_t selected_methods_visited = 0, selected_bodies_decoded = 0, class_defs_visited = 0;
    std::string query_id;
    std::vector<MethodRow> methods;
    std::vector<ClassRow> classes;
    bool operator==(const RuleRow&) const = default;
};
struct SourceRow {
    native_apk_candidate::Source source{};
    std::string matched_sha256;
    std::vector<RuleRow> rules;
    // native_apk_candidate::Source has no equality operator, so the fields are
    // compared explicitly here.
    bool operator==(const SourceRow& other) const {
        const auto& a = source;
        const auto& b = other.source;
        return a.slot == b.slot && a.input_index == b.input_index && a.central_index == b.central_index &&
               a.ordinal == b.ordinal && a.size == b.size && a.compressed_size == b.compressed_size &&
               a.crc == b.crc && matched_sha256 == other.matched_sha256 && rules == other.rules;
    }
};
struct InputRow {
    std::u16string slot;
    uint32_t sources = 0;
    uint64_t archive_bytes = 0, dex_bytes = 0, compressed_bytes = 0;
    bool operator==(const InputRow&) const = default;
};
struct ScanOutcome {
    std::vector<InputRow> inputs;
    std::vector<SourceRow> ordered;
    uint64_t archive_bytes = 0, dex_bytes = 0, compressed_bytes = 0;
};

// Converts a fresh scan response into the owned model. Throws
// std::runtime_error / dmg-backed errors on an inconsistent response.
ScanOutcome from_response(const native_apk_candidate::Response&);

// Serialises an outcome exactly as the JNI archive wire publishes it
// (0x31415044 DAP1 envelope, one 0x31514644 QFD1 block per source). Throws
// std::length_error when any limit is exceeded, matching the JNI mapping to
// DMG_BUDGET_EXCEEDED.
std::vector<uint8_t> encode_wire(const ScanOutcome&, uint64_t max_wire_bytes,
                                 uint64_t max_inner_wire_bytes);

// Cross-process-safe, single-file-per-key persistent cache.
//
// Thread-safe: scan() may run concurrently on one instance. The compiled plans
// are immutable after construction, reads are independent, and publication is
// write-to-temp + atomic replace, so concurrent publishers converge on one
// record. Directory writers are trusted; file checksums detect damage, not
// hostile replacement.
class Scanner final {
public:
    // Compiles the supplied rules once and binds them to the cache key. The
    // rule byte spans only need to stay valid for this constructor.
    Scanner(std::filesystem::path directory, const dmg_fast_rule_v1* rules,
            uint32_t rule_count, Config config = {});
    ~Scanner();
    Scanner(const Scanner&) = delete;
    Scanner& operator=(const Scanner&) = delete;

    // Same contract as native_apk_candidate::scan(). Throws whatever the
    // underlying scan throws; a thrown miss is never published.
    ScanOutcome scan(const std::vector<native_apk_candidate::Input>& inputs,
                     const native_apk_candidate::Limits& limits,
                     const dmg_fast_limits_v1& scan_limits);

    Statistics statistics() const noexcept;
    const std::string& ruleset_digest() const noexcept;
    Identity identity_level() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace dexmeguviz::apk_cache
