// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// APK-level scan-result cache. See cache/scan_cache.hpp for the contract.
//
// Record layout (little endian), one file per key:
//   header  64 B : "DMGSC001" | format u32 | parser u32 | level u32 |
//                  sections u32(=2) | reserved u32 | reserved u32 |
//                  file size u64 | section table offset u64 |
//                  0x01020304 u64 | 0 u64
//   table 2*24 B : index u32 | count u32(=1) | offset u64 | length u64
//   section 0    : key blob (rules + limits + per-input APK identity)
//   section 1    : published DAP1 wire bytes
//   trailer 64 B : lowercase hex SHA-256 of every preceding byte
//
// The file name is the SHA-256 of the key blob, so a changed APK, rule set or
// limit set simply addresses a different record. The stored key blob is
// re-compared on read, so a renamed or truncated record is rejected instead of
// served.
#include "cache/scan_cache.hpp"
#include "source/sha256.hpp"

#include "miniz.h"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <set>
#include <unordered_map>
#include <utility>

namespace dexmeguviz::apk_cache {
namespace {

constexpr uint32_t format_version = 1, parser_version = 1;
constexpr uint64_t header_bytes = 64, section_entry_bytes = 24, trailer_bytes = 64;
constexpr uint32_t section_kinds = 2;
constexpr uint64_t max_wire_text_units = 1u << 20;  // one wire string
constexpr std::string_view file_magic = "DMGSC001";

using Bytes = std::vector<uint8_t>;

// Every rejection inside the codec is a miss, never a caller-visible error: a
// damaged record must degrade to a real scan.
struct BadRecord {};

void require(bool condition) {
    if (!condition) throw BadRecord{};
}

void put_u32(Bytes& out, uint32_t value) {
    for (unsigned i = 0; i != 4; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

void put_u64(Bytes& out, uint64_t value) {
    for (unsigned i = 0; i != 8; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

void put_frame(Bytes& out, std::string_view text) {
    put_u64(out, text.size());
    out.insert(out.end(), text.begin(), text.end());
}

void put_text16(Bytes& out, std::u16string_view text) {
    put_u64(out, text.size());
    for (char16_t unit : text) {
        out.push_back(static_cast<uint8_t>(unit));
        out.push_back(static_cast<uint8_t>(unit >> 8));
    }
}

struct Reader {
    std::span<const uint8_t> bytes;
    size_t at = 0;

    uint64_t take(unsigned width) {
        require(at <= bytes.size() && width <= bytes.size() - at);
        uint64_t value = 0;
        for (unsigned i = 0; i != width; ++i) value |= uint64_t(bytes[at++]) << (8 * i);
        return value;
    }
    uint32_t u32() { return static_cast<uint32_t>(take(4)); }
    uint64_t u64() { return take(8); }
    bool done() const { return at == bytes.size(); }

    std::string frame(uint64_t cap) {
        const auto size = u64();
        require(size <= cap && size <= bytes.size() - at);
        std::string text(reinterpret_cast<const char*>(bytes.data() + at), static_cast<size_t>(size));
        at += static_cast<size_t>(size);
        return text;
    }
    std::u16string text16(uint64_t cap) {
        const auto units = u64();
        require(units <= cap && units <= (bytes.size() - at) / 2);
        std::u16string text(static_cast<size_t>(units), u'\0');
        for (auto& unit : text) {
            unit = static_cast<char16_t>(bytes[at] | (bytes[at + 1] << 8));
            at += 2;
        }
        return text;
    }
};

std::u16string text_of(const uint16_t* units, uint32_t length) {
    if (!length || !units) return {};
    return std::u16string(reinterpret_cast<const char16_t*>(units), length);
}

uint64_t mtime_count(std::filesystem::file_time_type time) {
    const auto ticks = time.time_since_epoch().count();
    static_assert(sizeof(ticks) <= sizeof(int64_t));
    return std::bit_cast<uint64_t>(static_cast<int64_t>(ticks));
}

bool link_safe(const std::filesystem::path& path) {
#ifdef _WIN32
    const auto attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT);
#else
    std::error_code error;
    return !std::filesystem::is_symlink(std::filesystem::symlink_status(path, error)) && !error;
#endif
}

void safe_ancestors(const std::filesystem::path& path) {
    for (auto current = path; !current.empty(); current = current.parent_path()) {
        if (std::filesystem::exists(current) && !link_safe(current))
            throw std::invalid_argument("scan cache directory traverses a link");
        if (current == current.parent_path()) break;
    }
}

std::string utf8(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

// DEX entry names accepted by native_apk_scan.cpp. nullopt means the archive
// cannot be fingerprinted the way it would be scanned, so the caller must skip
// caching and let the real scan report its own error.
std::optional<uint32_t> dex_ordinal(const std::string& name) {
    if (name == "classes.dex") return 1;
    if (name.size() < 12 || name.compare(0, 7, "classes") || name.compare(name.size() - 4, 4, ".dex"))
        return std::nullopt;
    const auto digits = name.substr(7, name.size() - 11);
    if (digits.empty() || digits[0] == '0') return std::nullopt;
    uint64_t value = 0;
    for (const char c : digits) {
        if (c < '0' || c > '9') return std::nullopt;
        value = value * 10 + static_cast<unsigned>(c - '0');
        if (value > INT32_MAX) return std::nullopt;
    }
    if (value < 2) return std::nullopt;
    return static_cast<uint32_t>(value);
}

struct DexEntry {
    uint32_t central_index = 0, ordinal = 0, crc = 0;
    uint64_t uncompressed = 0, compressed = 0;
    bool operator==(const DexEntry&) const = default;
};

std::string file_digest(const std::filesystem::path& path, uint64_t* bytes_read) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw BadRecord{};
    Sha256Stream hash;
    std::vector<uint8_t> chunk(1u << 20);
    for (;;) {
        in.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const auto got = static_cast<size_t>(in.gcount());
        if (!got) break;
        hash.update(chunk.data(), got);
        if (bytes_read) *bytes_read += got;
    }
    if (in.bad()) throw BadRecord{};
    return hash.finish();
}

// --- bounded DEX-entry fingerprint of one archive --------------------------

struct alignas(std::max_align_t) BlockHeader { size_t bytes; };
struct Budget { uint64_t used = 0, limit = 0; };

void* budget_alloc(void* opaque, size_t count, size_t size) {
    auto& budget = *static_cast<Budget*>(opaque);
    if (size && count > SIZE_MAX / size) return nullptr;
    const size_t bytes = count * size;
    if (bytes > SIZE_MAX - sizeof(BlockHeader) || bytes > budget.limit || budget.used > budget.limit - bytes)
        return nullptr;
    auto* header = static_cast<BlockHeader*>(std::malloc(sizeof(BlockHeader) + bytes));
    if (!header) return nullptr;
    header->bytes = bytes;
    budget.used += bytes;
    void* payload = header + 1;
    std::memset(payload, 0, bytes);
    return payload;
}

void budget_free(void* opaque, void* pointer) {
    if (!pointer) return;
    auto* header = static_cast<BlockHeader*>(pointer) - 1;
    auto& budget = *static_cast<Budget*>(opaque);
    budget.used -= header->bytes;
    std::free(header);
}

void* budget_realloc(void* opaque, void* pointer, size_t count, size_t size) {
    if (!pointer) return budget_alloc(opaque, count, size);
    if (size && count > SIZE_MAX / size) return nullptr;
    auto& budget = *static_cast<Budget*>(opaque);
    auto* header = static_cast<BlockHeader*>(pointer) - 1;
    const auto prior = header->bytes;
    const size_t bytes = count * size;
    if (bytes > SIZE_MAX - sizeof(BlockHeader) || bytes > budget.limit || budget.used - prior > budget.limit - bytes)
        return nullptr;
    auto* next = static_cast<BlockHeader*>(std::realloc(header, sizeof(BlockHeader) + bytes));
    if (!next) return nullptr;
    next->bytes = bytes;
    budget.used = budget.used - prior + bytes;
    return next + 1;
}

// Same reader contract as src/fast/native_apk_scan.cpp. This copy only reads
// identity material and never touches that file.
struct ZipReader {
    std::ifstream file;
    Budget budget;
    mz_zip_archive zip{};
    bool open = false;

    static size_t read(void* context, mz_uint64 offset, void* data, size_t count) {
        auto& self = *static_cast<ZipReader*>(context);
        if (offset > uint64_t(std::numeric_limits<std::streamoff>::max()) ||
            count > size_t(std::numeric_limits<std::streamsize>::max())) return 0;
        self.file.clear();
        self.file.seekg(static_cast<std::streamoff>(offset));
        if (!self.file) return 0;
        self.file.read(static_cast<char*>(data), static_cast<std::streamsize>(count));
        return static_cast<size_t>(self.file.gcount());
    }

    ZipReader(const std::filesystem::path& path, uint64_t size, uint64_t cap)
        : file(path, std::ios::binary), budget{0, cap} {
        if (!file) return;
        zip.m_pRead = read;
        zip.m_pIO_opaque = this;
        zip.m_pAlloc = budget_alloc;
        zip.m_pRealloc = budget_realloc;
        zip.m_pFree = budget_free;
        zip.m_pAlloc_opaque = &budget;
        open = mz_zip_reader_init(&zip, size, 0) != 0;
    }
    ~ZipReader() {
        if (open) mz_zip_reader_end(&zip);
    }
    ZipReader(const ZipReader&) = delete;
    ZipReader& operator=(const ZipReader&) = delete;
};

std::optional<std::vector<DexEntry>> dex_entries(const std::filesystem::path& path, uint64_t size,
                                                 uint64_t metadata_cap, uint32_t max_entries) {
    ZipReader reader(path, size, metadata_cap);
    if (!reader.open) return std::nullopt;
    const auto count = mz_zip_reader_get_num_files(&reader.zip);
    if (count > max_entries) return std::nullopt;
    std::vector<DexEntry> entries;
    std::set<std::string> names;
    for (mz_uint i = 0; i != count; ++i) {
        const auto needed = mz_zip_reader_get_filename(&reader.zip, i, nullptr, 0);
        if (!needed || needed > 65536) return std::nullopt;
        std::vector<char> name(needed);
        if (mz_zip_reader_get_filename(&reader.zip, i, name.data(), needed) != needed ||
            std::strlen(name.data()) != needed - 1) return std::nullopt;
        std::string text(name.data());
        const auto ordinal = dex_ordinal(text);
        if (!ordinal) continue;
        mz_zip_archive_file_stat stat{};
        if (!names.insert(text).second || !mz_zip_reader_file_stat(&reader.zip, i, &stat) || stat.m_is_directory)
            return std::nullopt;
        // Duplicate or unreadable DEX metadata makes the archive uncacheable:
        // the real scan decides the outcome, this pass only fingerprints.
        entries.push_back({static_cast<uint32_t>(i), *ordinal, stat.m_crc32,
                           stat.m_uncomp_size, stat.m_comp_size});
    }
    std::sort(entries.begin(), entries.end(), [](const DexEntry& a, const DexEntry& b) {
        return a.central_index < b.central_index;
    });
    return entries;
}

std::string read_whole(const std::filesystem::path& path, uint64_t size) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw BadRecord{};
    std::string text(static_cast<size_t>(size), '\0');
    size_t at = 0;
    while (at != text.size()) {
        const auto chunk = std::min<size_t>(65536, text.size() - at);
        in.read(text.data() + at, static_cast<std::streamsize>(chunk));
        if (in.gcount() != static_cast<std::streamsize>(chunk)) throw BadRecord{};
        at += chunk;
    }
    if (in.peek() != std::char_traits<char>::eof()) throw BadRecord{};
    return text;
}

// --- DAP1 wire codec, mirroring bindings/android/.../fast_query_jni.cpp -----

void put_wire_text(Bytes& out, const std::u16string& text) {
    if (text.size() > max_wire_text_units) throw std::length_error("fast wire text limit");
    put_u32(out, static_cast<uint32_t>(text.size()));
    for (char16_t unit : text) {
        out.push_back(static_cast<uint8_t>(unit));
        out.push_back(static_cast<uint8_t>(unit >> 8));
    }
}

void put_wire_ascii(Bytes& out, const std::string& text) {
    if (text.size() > 1024) throw std::length_error("fast wire query id limit");
    for (const char c : text)
        if (static_cast<unsigned char>(c) > 0x7f) throw std::length_error("fast wire query id is not ASCII");
    put_u32(out, static_cast<uint32_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
}

std::u16string wire_text(Reader& in) {
    const auto units = in.u32();
    require(units <= max_wire_text_units);
    require(uint64_t(units) * 2 <= in.bytes.size() - in.at);
    std::u16string text(units, u'\0');
    for (auto& unit : text) {
        unit = static_cast<char16_t>(in.bytes[in.at] | (in.bytes[in.at + 1] << 8));
        in.at += 2;
    }
    return text;
}

// The wire prefixes ASCII with a u32 count (see put_wire_ascii), not the u64
// frame used by the cache record itself.
std::string wire_ascii(Reader& in, uint32_t cap) {
    const auto size = in.u32();
    require(size <= cap && size <= in.bytes.size() - in.at);
    std::string text(reinterpret_cast<const char*>(in.bytes.data() + in.at), size);
    in.at += size;
    for (const char c : text)
        if (static_cast<unsigned char>(c) > 0x7f) throw BadRecord{};
    return text;
}

struct WireBudget { uint64_t rows = 0, calls = 0, text = 0; };
void account(WireBudget& budget, const std::u16string& text, const Limits& limits) {
    if (budget.text > limits.max_text_units || text.size() > limits.max_text_units - budget.text)
        throw BadRecord{};
    budget.text += text.size();
}

// --- pooled record payload ------------------------------------------------
// The DAP1 wire repeats owner/name/prototype for every row and every call. A
// 33-DEX APK produces ~66k rows, so a verbatim wire copy is ~52 MB and reading
// it back costs more than the scan it replaces. The record therefore stores the
// same model with a deduplicated string pool; encode_wire() still reconstructs
// the exact published bytes from the model, so equality with a fresh scan stays
// checkable byte for byte.
constexpr uint32_t model_version = 1;

class StringPool {
public:
    uint32_t intern(const std::u16string& text) {
        if (text.empty()) return 0;  // 0 is the reserved empty slot
        const auto found = index_.find(text);
        if (found != index_.end()) return found->second;
        const auto id = static_cast<uint32_t>(values_.size() + 1);
        values_.push_back(text);
        index_.emplace(text, id);
        return id;
    }
    const std::u16string& at(uint32_t id) const {
        if (!id) return empty_;
        require(id <= values_.size());
        return values_[id - 1];
    }
    size_t size() const { return values_.size(); }

private:
    std::vector<std::u16string> values_;
    std::unordered_map<std::u16string, uint32_t> index_;
    const std::u16string empty_{};
};

void write_model(const ScanOutcome& outcome, Bytes& out) {
    StringPool pool;
    // Pass 1 interns every string, so the pool can be written before the rows.
    for (const auto& item : outcome.ordered) {
        for (const auto& rule : item.rules) {
            for (const auto& row : rule.classes) pool.intern(row.descriptor);
            for (const auto& row : rule.methods) {
                pool.intern(row.owner), pool.intern(row.name), pool.intern(row.prototype);
                for (const auto& call : row.calls) {
                    pool.intern(call.owner), pool.intern(call.name), pool.intern(call.prototype),
                        pool.intern(call.extra_prototype);
                }
            }
        }
    }
    put_u32(out, model_version);
    put_u32(out, static_cast<uint32_t>(pool.size()));
    for (size_t i = 0; i != pool.size(); ++i) put_text16(out, pool.at(static_cast<uint32_t>(i + 1)));
    put_u32(out, static_cast<uint32_t>(outcome.inputs.size()));
    for (const auto& row : outcome.inputs) {
        put_text16(out, row.slot);
        put_u32(out, row.sources);
        put_u64(out, row.archive_bytes);
        put_u64(out, row.dex_bytes);
        put_u64(out, row.compressed_bytes);
    }
    put_u32(out, static_cast<uint32_t>(outcome.ordered.size()));
    for (const auto& item : outcome.ordered) {
        put_u32(out, item.source.input_index);
        put_u32(out, item.source.central_index);
        put_u32(out, item.source.ordinal);
        put_u64(out, item.source.size);
        put_u64(out, item.source.compressed_size);
        put_u32(out, item.source.crc);
        put_frame(out, item.matched_sha256);
        put_u32(out, static_cast<uint32_t>(item.rules.size()));
        for (const auto& rule : item.rules) {
            put_u32(out, rule.relation);
            put_u32(out, rule.execution_status);
            put_u32(out, rule.candidates_count);
            put_u32(out, rule.unknown_rows);
            put_u32(out, rule.result_limit);
            put_u32(out, rule.coverage);
            put_u32(out, rule.caller_asserted_exhaustive);
            put_u64(out, rule.selected_methods_visited);
            put_u64(out, rule.selected_bodies_decoded);
            put_u64(out, rule.class_defs_visited);
            put_frame(out, rule.query_id);
            const auto rows = rule.relation == 1 ? rule.classes.size() : rule.methods.size();
            put_u32(out, static_cast<uint32_t>(rows));
            if (rule.relation == 1) {
                for (const auto& row : rule.classes) {
                    put_u32(out, row.local_index);
                    put_u32(out, row.type_index);
                    put_u32(out, row.definition_offset);
                    put_u32(out, row.access_flags);
                    put_u32(out, pool.intern(row.descriptor));
                }
                continue;
            }
            for (const auto& row : rule.methods) {
                put_u32(out, row.method_ref);
                put_u32(out, row.access_flags);
                put_u32(out, row.declaration_offset);
                put_u32(out, row.code_offset);
                put_u32(out, pool.intern(row.owner));
                put_u32(out, pool.intern(row.name));
                put_u32(out, pool.intern(row.prototype));
                put_u32(out, static_cast<uint32_t>(row.calls.size()));
                for (const auto& call : row.calls) {
                    put_u32(out, call.pc);
                    put_u32(out, call.target_ref);
                    put_u32(out, call.extra_proto);
                    put_u32(out, call.opcode);
                    put_u32(out, call.reference_kind);
                    put_u32(out, pool.intern(call.owner));
                    put_u32(out, pool.intern(call.name));
                    put_u32(out, pool.intern(call.prototype));
                    put_u32(out, pool.intern(call.extra_prototype));
                }
            }
        }
    }
}

ScanOutcome read_model(std::span<const uint8_t> bytes, const Limits& limits,
                       const std::vector<std::u16string>& slots, uint32_t expected_rules) {
    Reader in{bytes};
    require(in.u32() == model_version);
    const auto pool_size = in.u32();
    require(pool_size <= limits.max_text_units);
    std::vector<std::u16string> pool(pool_size + 1);
    for (uint32_t i = 1; i <= pool_size; ++i) pool[i] = in.text16(limits.max_text_units);
    const auto lookup = [&](uint32_t id) -> const std::u16string& {
        require(id <= pool_size);
        return pool[id];
    };
    const auto inputs = in.u32();
    require(inputs == slots.size());
    ScanOutcome outcome;
    outcome.inputs.resize(inputs);
    for (uint32_t i = 0; i != inputs; ++i) {
        auto& row = outcome.inputs[i];
        row.slot = slots[i];
        require(in.text16(4096) == slots[i]);
        row.sources = in.u32();
        row.archive_bytes = in.u64();
        row.dex_bytes = in.u64();
        row.compressed_bytes = in.u64();
    }
    const auto sources = in.u32();
    require(sources <= 65536);
    outcome.ordered.resize(sources);
    WireBudget budget;
    for (auto& item : outcome.ordered) {
        auto& source = item.source;
        source.input_index = in.u32();
        source.central_index = in.u32();
        source.ordinal = in.u32();
        source.size = in.u64();
        source.compressed_size = in.u64();
        source.crc = in.u32();
        require(source.input_index < inputs);
        source.slot = slots[source.input_index];
        item.matched_sha256 = in.frame(64);
        const auto rules = in.u32();
        require(rules == expected_rules && rules <= limits.max_rules);
        item.rules.resize(rules);
        uint64_t rows_seen = 0, calls_seen = 0;
        for (auto& rule : item.rules) {
            rule.relation = in.u32();
            rule.execution_status = in.u32();
            rule.candidates_count = in.u32();
            rule.unknown_rows = in.u32();
            rule.result_limit = in.u32();
            rule.coverage = in.u32();
            rule.caller_asserted_exhaustive = in.u32();
            require(rule.coverage == DMG_COVERAGE_PARTIAL);
            rule.selected_methods_visited = in.u64();
            rule.selected_bodies_decoded = in.u64();
            rule.class_defs_visited = in.u64();
            rule.query_id = in.frame(1024);
            const auto rows = in.u32();
            require(rows == rule.candidates_count && rows <= 65536);
            require(rows_seen <= limits.max_rows && rows <= limits.max_rows - rows_seen);
            rows_seen += rows;
            require(rule.relation == 0 || rule.relation == 1);
            if (rule.relation == 1) {
                rule.classes.resize(rows);
                for (auto& row : rule.classes) {
                    row.local_index = in.u32();
                    row.type_index = in.u32();
                    row.definition_offset = in.u32();
                    row.access_flags = in.u32();
                    row.descriptor = lookup(in.u32());
                }
                continue;
            }
            rule.methods.resize(rows);
            for (auto& row : rule.methods) {
                row.method_ref = in.u32();
                row.access_flags = in.u32();
                row.declaration_offset = in.u32();
                row.code_offset = in.u32();
                row.owner = lookup(in.u32());
                row.name = lookup(in.u32());
                row.prototype = lookup(in.u32());
                const auto calls = in.u32();
                require(calls <= 100000);
                require(calls_seen <= limits.max_calls && calls <= limits.max_calls - calls_seen);
                calls_seen += calls;
                row.calls.resize(calls);
                for (auto& call : row.calls) {
                    call.pc = in.u32();
                    call.target_ref = in.u32();
                    call.extra_proto = in.u32();
                    call.opcode = in.u32();
                    call.reference_kind = in.u32();
                    call.owner = lookup(in.u32());
                    call.name = lookup(in.u32());
                    call.prototype = lookup(in.u32());
                    call.extra_prototype = lookup(in.u32());
                }
            }
        }
    }
    require(in.done());
    for (const auto& row : outcome.inputs) {
        if (outcome.archive_bytes > UINT64_MAX - row.archive_bytes) throw BadRecord{};
        outcome.archive_bytes += row.archive_bytes;
        if (outcome.dex_bytes > UINT64_MAX - row.dex_bytes) throw BadRecord{};
        outcome.dex_bytes += row.dex_bytes;
        if (outcome.compressed_bytes > UINT64_MAX - row.compressed_bytes) throw BadRecord{};
        outcome.compressed_bytes += row.compressed_bytes;
    }
    // Reserved: proves the encoded budget counters were not exceeded. The
    // text budget is intentionally not enforced on read: the pool stores each
    // distinct string once, while max_text_units bounds the expanded wire.
    (void)budget;
    return outcome;
}

std::vector<RuleRow> decode_qfd(Reader& in, const Limits& limits, WireBudget& budget) {
    require(in.u32() == 0x31514644u);
    const auto count = in.u32();
    require(count <= limits.max_rules);
    std::vector<RuleRow> rules(count);
    for (auto& rule : rules) {
        rule.relation = in.u32();
        rule.execution_status = in.u32();
        rule.unknown_rows = in.u32();
        rule.result_limit = in.u32();
        rule.caller_asserted_exhaustive = in.u32();
        rule.coverage = DMG_COVERAGE_PARTIAL;
        rule.selected_methods_visited = in.u64();
        rule.selected_bodies_decoded = in.u64();
        rule.class_defs_visited = in.u64();
        rule.query_id = wire_ascii(in, 1024);
        const auto rows = in.u32();
        require(rows <= 65536);
        if (budget.rows > limits.max_rows || rows > limits.max_rows - budget.rows) throw BadRecord{};
        budget.rows += rows;
        rule.candidates_count = rows;
        require(rule.relation == 0 || rule.relation == 1);
        if (rule.relation == 1) {
            for (uint32_t i = 0; i != rows; ++i) {
                ClassRow row;
                row.local_index = in.u32();
                row.type_index = in.u32();
                row.definition_offset = in.u32();
                row.access_flags = in.u32();
                row.descriptor = wire_text(in);
                account(budget, row.descriptor, limits);
                rule.classes.push_back(std::move(row));
            }
            continue;
        }
        for (uint32_t i = 0; i != rows; ++i) {
            MethodRow row;
            row.method_ref = in.u32();
            row.access_flags = in.u32();
            row.declaration_offset = in.u32();
            row.code_offset = in.u32();
            row.owner = wire_text(in);
            row.name = wire_text(in);
            row.prototype = wire_text(in);
            account(budget, row.owner, limits);
            account(budget, row.name, limits);
            account(budget, row.prototype, limits);
            const auto calls = in.u32();
            require(calls <= 100000);
            if (budget.calls > limits.max_calls || calls > limits.max_calls - budget.calls) throw BadRecord{};
            budget.calls += calls;
            row.calls.reserve(calls);
            for (uint32_t k = 0; k != calls; ++k) {
                CallRow call;
                call.pc = in.u32();
                call.target_ref = in.u32();
                call.extra_proto = in.u32();
                call.opcode = in.u32();
                call.reference_kind = in.u32();
                call.owner = wire_text(in);
                call.name = wire_text(in);
                call.prototype = wire_text(in);
                call.extra_prototype = wire_text(in);
                account(budget, call.owner, limits);
                account(budget, call.name, limits);
                account(budget, call.prototype, limits);
                account(budget, call.extra_prototype, limits);
                row.calls.push_back(std::move(call));
            }
            rule.methods.push_back(std::move(row));
        }
    }
    return rules;
}

ScanOutcome decode_wire(std::span<const uint8_t> bytes, const Limits& limits,
                        const std::vector<std::u16string>& slots, uint32_t expected_rules) {
    Reader in{bytes};
    require(in.u32() == 0x31415044u);
    const auto inputs = in.u32();
    require(inputs == slots.size());
    ScanOutcome outcome;
    outcome.inputs.resize(inputs);
    for (uint32_t i = 0; i != inputs; ++i) {
        auto& row = outcome.inputs[i];
        row.slot = slots[i];
        row.sources = in.u32();
        row.archive_bytes = in.u64();
        row.dex_bytes = in.u64();
        row.compressed_bytes = in.u64();
    }
    const auto sources = in.u32();
    require(sources <= 65536);
    outcome.ordered.resize(sources);
    WireBudget budget;
    for (auto& item : outcome.ordered) {
        auto& source = item.source;
        source.input_index = in.u32();
        source.central_index = in.u32();
        source.ordinal = in.u32();
        source.size = in.u64();
        source.compressed_size = in.u64();
        source.crc = in.u32();
        require(source.input_index < inputs);
        source.slot = slots[source.input_index];
        item.matched_sha256 = wire_ascii(in, 64);
        const auto inner = in.u32();
        require(inner <= in.bytes.size() - in.at);
        Reader block{in.bytes.subspan(in.at, inner)};
        in.at += inner;
        item.rules = decode_qfd(block, limits, budget);
        require(block.done());
        require(item.rules.size() == expected_rules);
    }
    require(in.done());
    // Totals are derived, not stored twice, so the model cannot disagree with
    // the per-input rows it was decoded from.
    for (const auto& row : outcome.inputs) {
        if (outcome.archive_bytes > UINT64_MAX - row.archive_bytes) throw BadRecord{};
        outcome.archive_bytes += row.archive_bytes;
        if (outcome.dex_bytes > UINT64_MAX - row.dex_bytes) throw BadRecord{};
        outcome.dex_bytes += row.dex_bytes;
        if (outcome.compressed_bytes > UINT64_MAX - row.compressed_bytes) throw BadRecord{};
        outcome.compressed_bytes += row.compressed_bytes;
    }
    return outcome;
}

struct IdentityFingerprint {
    std::filesystem::path canonical;
    uint64_t size = 0, modified = 0;
    std::vector<DexEntry> entries;
    std::string digest;
    bool operator==(const IdentityFingerprint&) const = default;
};

// The scan rejects a request with any out-of-range limit before doing work.
// Caching must not short-circuit that, so uncacheable requests take the real
// path and report the same error cold and warm. `workers` is a validity check,
// not a result-shaping value: native scan() rejects <1 and >32, so it is gated
// here instead of entering the key (a different worker count yields the same
// rows, and hashing it would split records for no gain).
bool cacheable_limits(const native_apk_candidate::Limits& limits, const dmg_fast_limits_v1& scan_limits) {
    return limits.workers >= 1 && limits.workers <= 32 && limits.max_inputs &&
           limits.max_sources_per_input && limits.max_sources &&
           limits.max_entries_per_input && limits.max_archive_bytes_per_input && limits.max_archive_bytes &&
           limits.max_dex_bytes_per_input && limits.max_dex_bytes && limits.max_one_dex_bytes &&
           limits.max_inflight_dex_bytes && limits.max_zip_metadata_bytes_per_reader && limits.max_total_rows &&
           scan_limits.struct_size == sizeof(scan_limits) && scan_limits.abi_version == DMG_ABI_VERSION &&
           scan_limits.caller_asserts_valid_sorted_dex == 1 && !scan_limits.reserved &&
           scan_limits.max_dex_bytes && scan_limits.max_total_rows && scan_limits.max_total_rows <= 65536 &&
           scan_limits.max_total_calls <= 100000 &&
           scan_limits.max_output_utf16_units && scan_limits.max_output_utf16_units <= 1048576 &&
           scan_limits.max_code_units && scan_limits.max_code_units <= 1048576 &&
           scan_limits.max_instructions && scan_limits.max_instructions <= 1048576;
}

}  // namespace

struct Scanner::Impl {
    std::filesystem::path directory;
    Config config;
    std::string ruleset_digest;
    std::vector<std::vector<uint8_t>> rule_bytes;
    std::vector<uint32_t> rule_capture;
    dmg_fast_plans_v1* plans = nullptr;
    std::atomic<uint64_t> hits{0}, misses{0}, rebuilds{0}, rejected{0};
    std::atomic<uint64_t> published{0}, write_failures{0}, bytes_read{0};
    std::atomic<uint64_t> entry_verifications{0}, digest_bytes{0};

    ~Impl() {
        if (plans) dmg_fast_plans_release_v1(plans);
    }

    bool fingerprint(const std::vector<native_apk_candidate::Input>& inputs,
                     const native_apk_candidate::Limits& limits,
                     std::vector<IdentityFingerprint>& out) {
        out.clear();
        out.resize(inputs.size());
        for (size_t i = 0; i != inputs.size(); ++i) {
            const auto& path = inputs[i].apk;
            std::error_code error;
            if (!std::filesystem::is_regular_file(path, error) || error) return false;
            auto& item = out[i];
            item.canonical = std::filesystem::canonical(path, error);
            if (error) return false;
            item.size = std::filesystem::file_size(path, error);
            if (error) return false;
            item.modified = mtime_count(std::filesystem::last_write_time(path, error));
            if (error) return false;
            const auto metadata_cap = limits.max_zip_metadata_bytes_per_reader;
            const auto entry_cap = limits.max_entries_per_input;
            if (config.identity == Identity::entries || config.identity == Identity::digest) {
                auto entries = dex_entries(path, item.size, metadata_cap, entry_cap);
                if (!entries) return false;
                item.entries = std::move(*entries);
                ++entry_verifications;
            }
            if (config.identity == Identity::digest) {
                uint64_t read = 0;
                try {
                    item.digest = file_digest(path, &read);
                } catch (...) {
                    return false;
                }
                digest_bytes += read;
            }
        }
        return true;
    }

    Bytes key_blob(const std::vector<native_apk_candidate::Input>& inputs,
                   const native_apk_candidate::Limits& limits,
                   const dmg_fast_limits_v1& scan_limits,
                   const std::vector<IdentityFingerprint>& fingerprints) const {
        Bytes blob;
        put_frame(blob, "DexMeguviz:apk-scan-cache:v1");
        put_u32(blob, format_version);
        put_u32(blob, parser_version);
        put_u32(blob, static_cast<uint32_t>(config.identity));
        put_u32(blob, static_cast<uint32_t>(rule_bytes.size()));
        for (size_t i = 0; i != rule_bytes.size(); ++i) {
            put_u32(blob, rule_capture[i]);
            put_u64(blob, rule_bytes[i].size());
            blob.insert(blob.end(), rule_bytes[i].begin(), rule_bytes[i].end());
        }
        // Every source/scan limit that can change acceptance or row content.
        // workers is excluded: it only changes dispatch order. Its validity range
        // is enforced by cacheable_limits() before any lookup instead, so an
        // out-of-range value can never hit a record published by a valid call.
        for (const uint64_t value : {uint64_t(limits.max_inputs), uint64_t(limits.max_sources_per_input),
                                     uint64_t(limits.max_sources), uint64_t(limits.max_entries_per_input),
                                     limits.max_archive_bytes_per_input, limits.max_archive_bytes,
                                     limits.max_dex_bytes_per_input, limits.max_dex_bytes,
                                     limits.max_one_dex_bytes, limits.max_inflight_dex_bytes,
                                     limits.max_zip_metadata_bytes_per_reader, limits.max_total_rows,
                                     uint64_t(limits.digest_matched_sources ? 1 : 0)})
            put_u64(blob, value);
        for (const uint64_t value : {scan_limits.max_dex_bytes, uint64_t(scan_limits.max_total_rows),
                                     uint64_t(scan_limits.max_total_calls), scan_limits.max_output_utf16_units,
                                     uint64_t(scan_limits.max_code_units), uint64_t(scan_limits.max_instructions)})
            put_u64(blob, value);
        put_u32(blob, static_cast<uint32_t>(inputs.size()));
        for (size_t i = 0; i != inputs.size(); ++i) {
            const auto& item = fingerprints[i];
            put_text16(blob, inputs[i].slot);
            put_u32(blob, inputs[i].allow_no_dex ? 1u : 0u);
            put_frame(blob, utf8(item.canonical));
            put_u64(blob, item.size);
            put_u64(blob, item.modified);
            put_u32(blob, static_cast<uint32_t>(item.entries.size()));
            for (const auto& entry : item.entries) {
                put_u32(blob, entry.central_index);
                put_u32(blob, entry.ordinal);
                put_u32(blob, entry.crc);
                put_u64(blob, entry.uncompressed);
                put_u64(blob, entry.compressed);
            }
            put_u32(blob, item.digest.empty() ? 0u : 1u);
            put_frame(blob, item.digest);
        }
        return blob;
    }

    Bytes envelope(const Bytes& blob, const Bytes& payload) const {
        const uint64_t table = header_bytes + section_kinds * section_entry_bytes;
        const uint64_t total = table + blob.size() + payload.size() + trailer_bytes;
        if (total > config.limits.max_file_bytes) throw std::length_error("scan cache record limit");
        Bytes out;
        out.reserve(static_cast<size_t>(total));
        out.insert(out.end(), file_magic.begin(), file_magic.end());
        put_u32(out, format_version);
        put_u32(out, parser_version);
        put_u32(out, static_cast<uint32_t>(config.identity));
        put_u32(out, section_kinds);
        put_u32(out, 0);
        put_u32(out, 0);
        put_u64(out, total);
        put_u64(out, table);
        put_u64(out, 0x01020304u);
        put_u64(out, 0);
        put_u32(out, 1);
        put_u32(out, 1);
        put_u64(out, table);
        put_u64(out, blob.size());
        put_u32(out, 2);
        put_u32(out, 1);
        put_u64(out, table + blob.size());
        put_u64(out, payload.size());
        out.insert(out.end(), blob.begin(), blob.end());
        out.insert(out.end(), payload.begin(), payload.end());
        const auto digest = sha256(std::span<const uint8_t>(out));
        out.insert(out.end(), digest.begin(), digest.end());
        return out;
    }

    // Empty optional on any miss or damaged record.
    std::optional<Bytes> load(const std::string& name, const Bytes& blob) {
        try {
            const auto path = directory / (name + ".dmscan");
            std::error_code error;
            if (!std::filesystem::is_regular_file(path, error) || error) return std::nullopt;
            if (!link_safe(path)) {
                ++rejected;
                return std::nullopt;
            }
            const auto size = std::filesystem::file_size(path, error);
            if (error || size < header_bytes + section_kinds * section_entry_bytes + trailer_bytes ||
                size > config.limits.max_file_bytes) {
                // A runt or oversize file cannot be validated, and publish()
                // treats any existing file as final. Drop it here too, or the
                // key would stay a miss forever and never be rebuilt.
                discard(name);
                ++rejected;
                return std::nullopt;
            }
            const auto bytes = read_whole(path, size);
            bytes_read += size;
            const auto body = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
            require(sha256(body.first(body.size() - trailer_bytes)) ==
                    std::string_view(bytes.data() + bytes.size() - trailer_bytes, trailer_bytes));
            Reader header{body};
            require(std::string_view(bytes.data(), 8) == file_magic);
            header.at = 8;
            require(header.u32() == format_version);
            require(header.u32() == parser_version);
            require(header.u32() == static_cast<uint32_t>(config.identity));
            require(header.u32() == section_kinds);
            require(header.u32() == 0 && header.u32() == 0);
            require(header.u64() == size);
            const auto table = header.u64();
            require(table == header_bytes + section_kinds * section_entry_bytes);
            require(header.u64() == 0x01020304u && header.u64() == 0);
            // The fixed header ends here; the section table follows.
            require(header.at == header_bytes);
            std::array<std::pair<uint64_t, uint64_t>, section_kinds> sections{};
            for (uint32_t i = 0; i != section_kinds; ++i) {
                require(header.u32() == i + 1 && header.u32() == 1);
                sections[i] = {header.u64(), header.u64()};
            }
            require(header.at == table);
            require(sections[0].first == table);
            require(sections[1].first == table + sections[0].second);
            require(sections[0].second == blob.size());
            require(sections[1].first + sections[1].second == size - trailer_bytes);
            const auto stored = body.subspan(static_cast<size_t>(sections[0].first),
                                             static_cast<size_t>(sections[0].second));
            require(std::equal(stored.begin(), stored.end(), blob.begin(), blob.end()));
            const auto begin = body.begin() + static_cast<std::ptrdiff_t>(sections[1].first);
            return Bytes(begin, begin + static_cast<std::ptrdiff_t>(sections[1].second));
        } catch (const BadRecord& bad) {
            (void)bad;
            // A record that exists but does not validate is removed so the next
            // publication for this key can land; otherwise the same damaged
            // file would be rejected forever.
            discard(name);
            ++rejected;
            return std::nullopt;
        } catch (...) {
            discard(name);
            ++rejected;
            return std::nullopt;
        }
    }

    // Removes a record that failed validation so a later publication for the
    // same key is not blocked by a file publish() would see as already present.
    // read_only means "never modify the directory", so a damaged record there is
    // only reported (rejected), never deleted.
    void discard(const std::string& name) const {
        if (config.read_only) return;
        std::error_code error;
        if (!link_safe(directory)) return;
        std::filesystem::remove(directory / (name + ".dmscan"), error);
    }

    void publish(const std::string& name, const Bytes& record) {
        try {
            require(record.size() <= config.limits.max_file_bytes);
            safe_ancestors(directory);
            const auto final = directory / (name + ".dmscan");
            std::error_code error;
            if (std::filesystem::is_regular_file(final, error) && !error) return;
            uint64_t used = 0;
            uint32_t count = 0;
            for (const auto& entry : std::filesystem::directory_iterator(directory)) {
                if (++count >= config.limits.max_directory_entries) throw BadRecord{};
                const auto size = entry.file_size(error);
                if (error || size > config.limits.max_directory_bytes ||
                    used > config.limits.max_directory_bytes - size)
                    throw BadRecord{};
                used += size;
            }
            // A full directory stops new publications; existing hits keep
            // working. Eviction is deliberately out of scope here.
            if (record.size() > config.limits.max_directory_bytes - used) throw BadRecord{};
            const auto pending = directory / (name + ".pending");
            {
                std::ofstream out(pending, std::ios::binary | std::ios::trunc);
                if (!out) throw BadRecord{};
                out.write(reinterpret_cast<const char*>(record.data()), static_cast<std::streamsize>(record.size()));
                out.flush();
                if (!out) throw BadRecord{};
            }
            error.clear();
            std::filesystem::create_hard_link(pending, final, error);
            std::error_code ignored;
            std::filesystem::remove(pending, ignored);
            if (error) throw BadRecord{};
            ++published;
        } catch (...) {
            ++write_failures;
        }
    }
};

Scanner::Scanner(std::filesystem::path directory, const dmg_fast_rule_v1* rules, uint32_t rule_count, Config config)
    : impl_(std::make_unique<Impl>()) {
    if (!rules || !rule_count) throw std::invalid_argument("scan cache needs at least one rule");
    if (rule_count > 16) throw std::invalid_argument("scan cache rule limit");
    if (!config.limits.max_file_bytes || config.limits.max_file_bytes > (256u << 20) ||
        config.limits.max_directory_bytes < config.limits.max_file_bytes ||
        config.limits.max_directory_entries < 2 || !config.limits.max_inputs || !config.limits.max_rules ||
        !config.limits.max_rows || !config.limits.max_calls || !config.limits.max_text_units)
        throw std::invalid_argument("invalid scan cache limits");
    if (config.limits.max_rules < rule_count) throw std::invalid_argument("scan cache rule budget too small");
    impl_->directory = std::filesystem::absolute(directory).lexically_normal();
    impl_->config = config;
    safe_ancestors(impl_->directory);
    std::filesystem::create_directories(impl_->directory);
    safe_ancestors(impl_->directory);
    impl_->rule_bytes.resize(rule_count);
    impl_->rule_capture.resize(rule_count);
    Bytes material;
    put_frame(material, "DexMeguviz:apk-scan-ruleset:v1");
    put_u32(material, static_cast<uint32_t>(rule_count));
    for (uint32_t i = 0; i != rule_count; ++i) {
        if (!rules[i].bytes || !rules[i].size) throw std::invalid_argument("scan cache rule must be non-empty");
        impl_->rule_bytes[i].assign(rules[i].bytes, rules[i].bytes + rules[i].size);
        impl_->rule_capture[i] = rules[i].capture_calls;
        put_u32(material, rules[i].capture_calls);
        put_u64(material, rules[i].size);
        material.insert(material.end(), rules[i].bytes, rules[i].bytes + rules[i].size);
    }
    impl_->ruleset_digest = sha256(std::span<const uint8_t>(material));
    uint32_t failed = UINT32_MAX;
    dmg_error error{};
    const auto status = dmg_fast_compile_v1(rules, rule_count, &impl_->plans, &failed, &error);
    if (status != DMG_OK || !impl_->plans)
        throw CompileFailure(status == DMG_OK ? DMG_INTERNAL_ERROR : status, failed, error);
}

Scanner::~Scanner() = default;

ScanOutcome Scanner::scan(const std::vector<native_apk_candidate::Input>& inputs,
                          const native_apk_candidate::Limits& limits,
                          const dmg_fast_limits_v1& scan_limits) {
    if (inputs.empty() || inputs.size() > impl_->config.limits.max_inputs)
        throw std::invalid_argument("invalid scan cache request");
    std::vector<std::u16string> slots;
    slots.reserve(inputs.size());
    for (const auto& input : inputs) {
        if (input.slot.empty() || input.slot.size() > 4096 || input.slot.find(u'\0') != std::u16string::npos)
            throw std::invalid_argument("invalid slot");
        for (const auto& prior : slots)
            if (prior == input.slot) throw std::invalid_argument("duplicate slot");
        slots.push_back(input.slot);
    }

    const bool requested = cacheable_limits(limits, scan_limits);
    std::vector<IdentityFingerprint> fingerprints;
    Bytes blob;
    std::string name;
    bool cacheable = requested && impl_->fingerprint(inputs, limits, fingerprints);
    if (cacheable) {
        blob = impl_->key_blob(inputs, limits, scan_limits, fingerprints);
        name = sha256(std::span<const uint8_t>(blob));
        auto stored = impl_->load(name, blob);
        if (stored) {
            try {
                auto outcome = read_model(*stored, impl_->config.limits, slots,
                                          static_cast<uint32_t>(impl_->rule_bytes.size()));
                ++impl_->hits;
                return outcome;
            } catch (const BadRecord&) {
                // A damaged record body is a miss, never an error: the record
                // is dropped and the real scan rebuilds it.
                impl_->discard(name);
                ++impl_->rejected;
            } catch (...) {
                impl_->discard(name);
                ++impl_->rejected;
            }
        }
        ++impl_->misses;
    }

    auto response = native_apk_candidate::scan(inputs, limits, impl_->plans, scan_limits);
    auto outcome = from_response(response);
    ++impl_->rebuilds;
    if (!cacheable || impl_->config.read_only) return outcome;
    try {
        // native_apk_scan.cpp re-checks identity after its workers join; this
        // re-check keeps a record from being filed under a stale key even if
        // that guarantee ever changes.
        std::vector<IdentityFingerprint> after;
        if (!impl_->fingerprint(inputs, limits, after) || !(after == fingerprints)) return outcome;
        Bytes payload;
        write_model(outcome, payload);
        impl_->publish(name, impl_->envelope(blob, payload));
    } catch (...) {
        ++impl_->write_failures;
    }
    return outcome;
}

Statistics Scanner::statistics() const noexcept {
    return {impl_->hits.load(), impl_->misses.load(), impl_->rebuilds.load(), impl_->rejected.load(),
            impl_->published.load(), impl_->write_failures.load(), impl_->bytes_read.load(),
            impl_->entry_verifications.load(), impl_->digest_bytes.load()};
}

const std::string& Scanner::ruleset_digest() const noexcept { return impl_->ruleset_digest; }

Identity Scanner::identity_level() const noexcept { return impl_->config.identity; }

ScanOutcome from_response(const native_apk_candidate::Response& response) {
    ScanOutcome outcome;
    outcome.inputs.reserve(response.inputs.size());
    for (const auto& input : response.inputs)
        outcome.inputs.push_back({input.slot, input.sources, input.archive_bytes, input.dex_bytes,
                                  input.compressed_bytes});
    outcome.archive_bytes = response.archive_bytes;
    outcome.dex_bytes = response.dex_bytes;
    outcome.compressed_bytes = response.compressed_bytes;
    outcome.ordered.reserve(response.ordered.size());
    for (const auto& item : response.ordered) {
        SourceRow row;
        row.source = item.source;
        row.matched_sha256 = item.matched_sha256;
        uint32_t count = 0;
        if (dmg_fast_results_count_v1(item.result.get(), &count) != DMG_OK)
            throw std::runtime_error("fast result count");
        row.rules.resize(count);
        for (uint32_t i = 0; i != count; ++i) {
            auto& rule = row.rules[i];
            dmg_fast_rule_info_v1 info{};
            if (dmg_fast_rule_info_get_v1(item.result.get(), i, &info) != DMG_OK)
                throw std::runtime_error("fast rule result");
            rule.relation = info.relation;
            rule.execution_status = info.execution_status;
            rule.unknown_rows = info.unknown_rows;
            rule.result_limit = info.result_limit;
            rule.coverage = info.coverage;
            rule.caller_asserted_exhaustive = info.caller_asserted_exhaustive;
            rule.selected_methods_visited = info.selected_methods_visited;
            rule.selected_bodies_decoded = info.selected_bodies_decoded;
            rule.class_defs_visited = info.class_defs_visited;
            rule.query_id = info.query_id ? info.query_id : "";
            rule.candidates_count = info.candidates_count;
            if (info.relation == 1) {
                rule.classes.resize(info.candidates_count);
                for (uint32_t j = 0; j != info.candidates_count; ++j) {
                    dmg_fast_class_v1 value{};
                    if (dmg_fast_class_get_v1(item.result.get(), i, j, &value) != DMG_OK)
                        throw std::runtime_error("fast class row");
                    auto& target = rule.classes[j];
                    target.local_index = value.local_index;
                    target.type_index = value.type_index;
                    target.definition_offset = value.definition_offset;
                    target.access_flags = value.access_flags;
                    target.descriptor = text_of(value.descriptor, value.descriptor_length);
                }
                continue;
            }
            if (info.relation != 0) throw std::runtime_error("unknown fast relation");
            rule.methods.resize(info.candidates_count);
            for (uint32_t j = 0; j != info.candidates_count; ++j) {
                dmg_fast_method_v1 value{};
                if (dmg_fast_method_get_v1(item.result.get(), i, j, &value) != DMG_OK)
                    throw std::runtime_error("fast method row");
                auto& target = rule.methods[j];
                target.method_ref = value.method_ref;
                target.access_flags = value.access_flags;
                target.declaration_offset = value.declaration_offset;
                target.code_offset = value.code_offset;
                target.owner = text_of(value.owner, value.owner_length);
                target.name = text_of(value.name, value.name_length);
                target.prototype = text_of(value.prototype, value.prototype_length);
                target.calls.resize(value.call_count);
                for (uint32_t k = 0; k != value.call_count; ++k) {
                    dmg_fast_call_v1 call{};
                    if (dmg_fast_call_get_v1(item.result.get(), i, j, k, &call) != DMG_OK)
                        throw std::runtime_error("fast call row");
                    auto& out = target.calls[k];
                    out.pc = call.pc;
                    out.target_ref = call.target_ref;
                    out.extra_proto = call.extra_proto;
                    out.opcode = call.opcode;
                    out.reference_kind = call.reference_kind;
                    out.owner = text_of(call.owner, call.owner_length);
                    out.name = text_of(call.name, call.name_length);
                    out.prototype = text_of(call.prototype, call.prototype_length);
                    out.extra_prototype = text_of(call.extra_prototype, call.extra_prototype_length);
                }
            }
        }
        outcome.ordered.push_back(std::move(row));
    }
    return outcome;
}

std::vector<uint8_t> encode_wire(const ScanOutcome& outcome, uint64_t max_wire_bytes,
                                 uint64_t max_inner_wire_bytes) {
    Bytes wire;
    put_u32(wire, 0x31415044u);
    put_u32(wire, static_cast<uint32_t>(outcome.inputs.size()));
    for (const auto& input : outcome.inputs) {
        put_u32(wire, input.sources);
        put_u64(wire, input.archive_bytes);
        put_u64(wire, input.dex_bytes);
        put_u64(wire, input.compressed_bytes);
    }
    put_u32(wire, static_cast<uint32_t>(outcome.ordered.size()));
    for (const auto& item : outcome.ordered) {
        const auto& source = item.source;
        put_u32(wire, source.input_index);
        put_u32(wire, source.central_index);
        put_u32(wire, source.ordinal);
        put_u64(wire, source.size);
        put_u64(wire, source.compressed_size);
        put_u32(wire, source.crc);
        put_wire_ascii(wire, item.matched_sha256);
        Bytes block;
        put_u32(block, 0x31514644u);
        if (item.rules.size() > 16) throw std::length_error("fast wire rule limit");
        put_u32(block, static_cast<uint32_t>(item.rules.size()));
        for (const auto& rule : item.rules) {
            put_u32(block, rule.relation);
            put_u32(block, rule.execution_status);
            put_u32(block, rule.unknown_rows);
            put_u32(block, rule.result_limit);
            put_u32(block, rule.caller_asserted_exhaustive);
            put_u64(block, rule.selected_methods_visited);
            put_u64(block, rule.selected_bodies_decoded);
            put_u64(block, rule.class_defs_visited);
            put_wire_ascii(block, rule.query_id);
            const auto rows = rule.relation == 1 ? rule.classes.size() : rule.methods.size();
            if (rows > 65536) throw std::length_error("fast wire row limit");
            put_u32(block, static_cast<uint32_t>(rows));
            if (rule.relation == 1) {
                for (const auto& row : rule.classes) {
                    put_u32(block, row.local_index);
                    put_u32(block, row.type_index);
                    put_u32(block, row.definition_offset);
                    put_u32(block, row.access_flags);
                    put_wire_text(block, row.descriptor);
                }
                continue;
            }
            if (rule.relation != 0) throw std::runtime_error("unknown fast relation");
            for (const auto& row : rule.methods) {
                put_u32(block, row.method_ref);
                put_u32(block, row.access_flags);
                put_u32(block, row.declaration_offset);
                put_u32(block, row.code_offset);
                put_wire_text(block, row.owner);
                put_wire_text(block, row.name);
                put_wire_text(block, row.prototype);
                if (row.calls.size() > 100000) throw std::length_error("fast wire call limit");
                put_u32(block, static_cast<uint32_t>(row.calls.size()));
                for (const auto& call : row.calls) {
                    put_u32(block, call.pc);
                    put_u32(block, call.target_ref);
                    put_u32(block, call.extra_proto);
                    put_u32(block, call.opcode);
                    put_u32(block, call.reference_kind);
                    put_wire_text(block, call.owner);
                    put_wire_text(block, call.name);
                    put_wire_text(block, call.prototype);
                    put_wire_text(block, call.extra_prototype);
                }
            }
        }
        if (block.size() > max_inner_wire_bytes || block.size() > UINT32_MAX)
            throw std::length_error("fast inner wire limit");
        put_u32(wire, static_cast<uint32_t>(block.size()));
        wire.insert(wire.end(), block.begin(), block.end());
    }
    if (wire.size() > max_wire_bytes) throw std::length_error("fast wire limit");
    return wire;
}

}  // namespace dexmeguviz::apk_cache
