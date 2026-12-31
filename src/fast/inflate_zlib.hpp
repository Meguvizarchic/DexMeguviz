// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
// Optional system-zlib inflate backend for the fast APK path.
//
// Status: evaluation only. This file is deliberately self-contained (zlib plus
// the C++ standard library) and is NOT referenced by the core CMake target, so
// it cannot change production behaviour until the build wires it in
// explicitly. It exists to answer one question with measurements rather than
// assumption: is a real zlib `inflate()` faster than miniz's `tinfl_*` on the
// exact DEX entries the fast path decompresses?
//
// Scope, stated explicitly rather than implied:
//   * stored (method 0) and deflate (method 8) entries only;
//   * ZIP64, encryption, multi-disk and data-descriptor archives are rejected
//     with a named status, never silently misread;
//   * the central directory is read once into memory under an explicit byte
//     cap; the local header is re-read per extraction (miniz does the same, so
//     the comparison in benchmarks/fast/zlib_inflate_bench.cpp stays fair);
//   * the ZIP entry CRC-32 is verified with zlib's crc32() after inflating,
//     which is the same IEEE polynomial miniz checks.
// This checks ZIP entry integrity only. It does not verify APK signatures, class loading, or DEX validity.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace dexmeguviz::fast::zlib_entry {

enum class Status {
    Ok = 0,
    OpenFailed,          // archive missing or unreadable
    BadArchive,          // EOCD / central directory / local header malformed
    Zip64Unsupported,    // ZIP64 sentinel values in the fields we need
    EncryptedUnsupported,
    MethodUnsupported,   // not stored and not deflate
    EntryTooLarge,       // uncompressed size above the caller's cap
    MetadataTooLarge,    // central directory above the caller's cap
    Truncated,           // declared byte ranges fall outside the file
    ReadFailed,
    InflateFailed,
    CrcMismatch,
};

const char* status_name(Status status) noexcept;

struct Limits {
    uint64_t max_entries = 200000;
    uint64_t max_metadata_bytes = 64ull << 20;
    uint64_t max_entry_uncompressed = 512ull << 20;
};

struct Entry {
    std::string name;
    uint16_t method = 0;
    uint16_t flags = 0;
    uint32_t crc32 = 0;
    uint64_t compressed_size = 0;
    uint64_t uncompressed_size = 0;
    uint64_t local_header_offset = 0;
};

// Read-only view over one ZIP archive's central directory.
class Archive {
public:
    ~Archive();
    Archive(const Archive&) = delete;
    Archive& operator=(const Archive&) = delete;

    // `status` is set to Ok on success and to the first failure otherwise.
    static std::unique_ptr<Archive> open(const std::filesystem::path& path,
                                         const Limits& limits,
                                         Status& status);

    size_t entry_count() const noexcept;
    const Entry& entry(size_t index) const;

    // DEX entries in ordinal order: classes.dex, classes2.dex, ... Non-canonical
    // ordinals ("classes01.dex", "classes1.dex") are ignored, which matches the
    // production ordinal() rules closely enough for sizing a benchmark; the
    // benchmark asserts the resulting count against the archive it measures.
    std::vector<size_t> dex_entries() const;

    // Inflates entry `index` into `out`, which is resized to the uncompressed
    // size, then verifies the ZIP CRC-32. On failure `out` is left resized but
    // its contents are unspecified.
    Status extract(size_t index, std::vector<uint8_t>& out) const;

    // Same, into a caller-provided buffer of at least the uncompressed size.
    Status extract(size_t index, uint8_t* dst, size_t capacity, size_t& produced) const;

    // Copies the entry's stored bytes (the raw DEFLATE stream for method 8)
    // without decompressing. Used by the benchmark to time two decoders on
    // identical resident input instead of charging one of them for file I/O.
    Status read_compressed(size_t index, std::vector<uint8_t>& out) const;

private:
    Archive();
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Inflate a raw DEFLATE stream (no zlib/gzip wrapper) from memory. Returns the
// number of bytes produced, or 0 on failure; a successful empty stream is
// reported as Status::Ok with produced == 0.
Status inflate_raw(const uint8_t* src, size_t src_len,
                   uint8_t* dst, size_t dst_len, size_t& produced) noexcept;

}  // namespace dexmeguviz::fast::zlib_entry
