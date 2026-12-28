// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// Optional system-zlib inflate backend for the fast APK path. Evaluation only;
// see inflate_zlib.hpp for the stated scope and limits.

#include "inflate_zlib.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>
#include <system_error>
#include <utility>

#include <zlib.h>

namespace dexmeguviz::fast::zlib_entry {
namespace {

constexpr uint32_t kEocdSig = 0x06054b50u;
constexpr uint32_t kCentralSig = 0x02014b50u;
constexpr uint32_t kLocalSig = 0x04034b50u;
constexpr size_t kEocdSize = 22;
constexpr size_t kCentralSize = 46;
constexpr size_t kLocalSize = 30;
constexpr uint16_t kFlagEncrypted = 1u << 0;
constexpr uint16_t kFlagDataDescriptor = 1u << 3;
constexpr uint16_t kMethodStored = 0;
constexpr uint16_t kMethodDeflate = 8;
constexpr uint64_t kZip64Sentinel32 = 0xFFFFFFFFull;
constexpr uint64_t kZip64Sentinel16 = 0xFFFFull;

uint16_t read16(const uint8_t* p) { return uint16_t(p[0] | (uint16_t(p[1]) << 8)); }
uint32_t read32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
uint64_t read64(const uint8_t* p) {
    return uint64_t(read32(p)) | (uint64_t(read32(p + 4)) << 32);
}

bool is_canonical_dex_ordinal(const std::string& name, uint32_t& ordinal) {
    if (name == "classes.dex") {
        ordinal = 1;
        return true;
    }
    constexpr char kPrefix[] = "classes";
    constexpr char kSuffix[] = ".dex";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
    if (name.size() <= kPrefixLen + kSuffixLen) return false;
    if (name.compare(0, kPrefixLen, kPrefix) != 0) return false;
    if (name.compare(name.size() - kSuffixLen, kSuffixLen, kSuffix) != 0) return false;
    const std::string digits = name.substr(kPrefixLen, name.size() - kPrefixLen - kSuffixLen);
    if (digits.empty() || digits[0] == '0') return false;
    uint64_t value = 0;
    for (const char c : digits) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + uint64_t(c - '0');
        if (value > INT32_MAX) return false;
    }
    if (value < 2) return false;  // "classes1.dex" is not canonical
    ordinal = uint32_t(value);
    return true;
}

}  // namespace

const char* status_name(Status status) noexcept {
    switch (status) {
    case Status::Ok: return "Ok";
    case Status::OpenFailed: return "OpenFailed";
    case Status::BadArchive: return "BadArchive";
    case Status::Zip64Unsupported: return "Zip64Unsupported";
    case Status::EncryptedUnsupported: return "EncryptedUnsupported";
    case Status::MethodUnsupported: return "MethodUnsupported";
    case Status::EntryTooLarge: return "EntryTooLarge";
    case Status::MetadataTooLarge: return "MetadataTooLarge";
    case Status::Truncated: return "Truncated";
    case Status::ReadFailed: return "ReadFailed";
    case Status::InflateFailed: return "InflateFailed";
    case Status::CrcMismatch: return "CrcMismatch";
    }
    return "Unknown";
}

struct Archive::Impl {
    std::filesystem::path path;
    std::ifstream file;
    uint64_t size = 0;
    std::vector<Entry> entries;
};

Archive::Archive() = default;
Archive::~Archive() = default;

std::unique_ptr<Archive> Archive::open(const std::filesystem::path& path, const Limits& limits,
                                       Status& status) {
    status = Status::OpenFailed;
    auto archive = std::unique_ptr<Archive>(new Archive());
    auto impl = std::make_unique<Impl>();
    impl->path = path;
    impl->file.open(path, std::ios::binary);
    if (!impl->file) return nullptr;

    std::error_code ec;
    const auto file_size = std::filesystem::file_size(path, ec);
    if (ec) {
        status = Status::OpenFailed;
        return nullptr;
    }
    impl->size = file_size;

    // Locate the end-of-central-directory record. Its comment field is at most
    // 64 KiB, so the search window is bounded and no full-file scan happens.
    auto& file = impl->file;
    constexpr uint64_t kMaxComment = 0xFFFF;
    const uint64_t tail_len = std::min<uint64_t>(impl->size, kEocdSize + kMaxComment);
    if (tail_len < kEocdSize) {
        status = Status::BadArchive;
        return nullptr;
    }
    // static_cast rather than a `size_t(n)` spelling: the latter is parsed as a
    // function declaration (most vexing parse) and produces a confusing error at
    // the next use of the name.
    std::vector<uint8_t> tail(static_cast<size_t>(tail_len));
    file.seekg(std::streamoff(impl->size - tail_len));
    file.read(reinterpret_cast<char*>(tail.data()), std::streamsize(tail.size()));
    if (size_t(file.gcount()) != tail.size()) {
        status = Status::ReadFailed;
        return nullptr;
    }
    size_t eocd_at = SIZE_MAX;
    for (size_t i = tail.size() - kEocdSize + 1; i-- > 0;) {
        if (read32(tail.data() + i) == kEocdSig &&
            read16(tail.data() + i + 20) == tail.size() - i - kEocdSize) {
            eocd_at = i;
            break;
        }
    }
    if (eocd_at == SIZE_MAX) {
        status = Status::BadArchive;
        return nullptr;
    }
    const uint8_t* eocd = tail.data() + eocd_at;
    const uint64_t disk_number = read16(eocd + 4);
    const uint64_t cd_disk = read16(eocd + 6);
    const uint64_t entries_on_disk = read16(eocd + 8);
    const uint64_t entry_count = read16(eocd + 10);
    const uint64_t cd_size = read32(eocd + 12);
    const uint64_t cd_offset = read32(eocd + 16);
    if (disk_number != 0 || cd_disk != 0 || entries_on_disk != entry_count ||
        entry_count == kZip64Sentinel16 || cd_size == kZip64Sentinel32 ||
        cd_offset == kZip64Sentinel32) {
        status = Status::Zip64Unsupported;
        return nullptr;
    }
    if (entry_count > limits.max_entries || cd_size > limits.max_metadata_bytes ||
        cd_offset > impl->size || cd_size > impl->size - cd_offset) {
        status = cd_size > limits.max_metadata_bytes ? Status::MetadataTooLarge : Status::Truncated;
        return nullptr;
    }

    std::vector<uint8_t> central(static_cast<size_t>(cd_size));
    file.clear();
    file.seekg(std::streamoff(cd_offset));
    file.read(reinterpret_cast<char*>(central.data()), std::streamsize(central.size()));
    if (size_t(file.gcount()) != central.size()) {
        status = Status::ReadFailed;
        return nullptr;
    }

    impl->entries.reserve(size_t(entry_count));
    size_t at = 0;
    for (uint64_t i = 0; i != entry_count; ++i) {
        if (at + kCentralSize > central.size() || read32(central.data() + at) != kCentralSig) {
            status = Status::BadArchive;
            return nullptr;
        }
        const uint8_t* h = central.data() + at;
        const uint16_t flags = read16(h + 8);
        const uint16_t method = read16(h + 10);
        const uint32_t crc = read32(h + 16);
        const uint32_t compressed = read32(h + 20);
        const uint32_t uncompressed = read32(h + 24);
        const uint16_t name_len = read16(h + 28);
        const uint16_t extra_len = read16(h + 30);
        const uint16_t comment_len = read16(h + 32);
        const uint32_t local_offset = read32(h + 42);
        const size_t name_at = at + kCentralSize;
        if (name_at + name_len + extra_len + comment_len > central.size()) {
            status = Status::BadArchive;
            return nullptr;
        }
        if (compressed == kZip64Sentinel32 || uncompressed == kZip64Sentinel32 ||
            local_offset == kZip64Sentinel32) {
            status = Status::Zip64Unsupported;
            return nullptr;
        }
        Entry entry;
        entry.name.assign(reinterpret_cast<const char*>(central.data() + name_at), name_len);
        entry.method = method;
        entry.flags = flags;
        entry.crc32 = crc;
        entry.compressed_size = compressed;
        entry.uncompressed_size = uncompressed;
        entry.local_header_offset = local_offset;
        impl->entries.push_back(std::move(entry));
        at = name_at + name_len + extra_len + comment_len;
    }

    archive->impl_ = std::move(impl);
    status = Status::Ok;
    return archive;
}

size_t Archive::entry_count() const noexcept { return impl_ ? impl_->entries.size() : 0; }

const Entry& Archive::entry(size_t index) const { return impl_->entries.at(index); }

std::vector<size_t> Archive::dex_entries() const {
    std::vector<std::pair<uint32_t, size_t>> found;
    for (size_t i = 0; i != impl_->entries.size(); ++i) {
        uint32_t ordinal = 0;
        if (is_canonical_dex_ordinal(impl_->entries[i].name, ordinal)) found.emplace_back(ordinal, i);
    }
    std::sort(found.begin(), found.end());
    std::vector<size_t> order;
    order.reserve(found.size());
    for (const auto& [ordinal, index] : found) order.push_back(index);
    return order;
}

Status Archive::extract(size_t index, std::vector<uint8_t>& out) const {
    const Entry& e = entry(index);
    if (e.uncompressed_size > std::numeric_limits<size_t>::max()) return Status::EntryTooLarge;
    out.resize(size_t(e.uncompressed_size));
    size_t produced = 0;
    return extract(index, out.data(), out.size(), produced);
}

Status Archive::extract(size_t index, uint8_t* dst, size_t capacity, size_t& produced) const {
    produced = 0;
    if (!impl_ || !impl_->file.is_open()) return Status::OpenFailed;
    const Entry& e = entry(index);
    if (e.flags & kFlagEncrypted) return Status::EncryptedUnsupported;
    if (e.method != kMethodStored && e.method != kMethodDeflate) return Status::MethodUnsupported;
    if (e.uncompressed_size > capacity) return Status::EntryTooLarge;

    std::vector<uint8_t> compressed;
    const Status read_status = read_compressed(index, compressed);
    if (read_status != Status::Ok) return read_status;

    if (e.method == kMethodStored) {
        if (compressed.size() != size_t(e.uncompressed_size)) return Status::BadArchive;
        if (!compressed.empty()) std::memcpy(dst, compressed.data(), compressed.size());
        produced = compressed.size();
    } else {
        size_t written = 0;
        const Status status = inflate_raw(compressed.data(), compressed.size(), dst, capacity, written);
        if (status != Status::Ok) return status;
        if (written != e.uncompressed_size) return Status::InflateFailed;
        produced = written;
    }

    const uLong actual = crc32(crc32(0L, Z_NULL, 0), dst, uInt(produced));
    if (uint32_t(actual) != e.crc32) return Status::CrcMismatch;
    return Status::Ok;
}

Status Archive::read_compressed(size_t index, std::vector<uint8_t>& out) const {
    out.clear();
    if (!impl_ || !impl_->file.is_open()) return Status::OpenFailed;
    const Entry& e = entry(index);
    if (e.flags & kFlagEncrypted) return Status::EncryptedUnsupported;
    if (e.method != kMethodStored && e.method != kMethodDeflate) return Status::MethodUnsupported;
    if (e.local_header_offset > impl_->size || kLocalSize > impl_->size - e.local_header_offset) {
        return Status::Truncated;
    }

    auto& file = impl_->file;
    uint8_t local[kLocalSize];
    file.clear();
    file.seekg(std::streamoff(e.local_header_offset));
    file.read(reinterpret_cast<char*>(local), std::streamsize(sizeof(local)));
    if (size_t(file.gcount()) != sizeof(local) || read32(local) != kLocalSig) {
        return Status::BadArchive;
    }
    const uint64_t data_offset =
        e.local_header_offset + kLocalSize + read16(local + 26) + read16(local + 28);
    if (data_offset > impl_->size || e.compressed_size > impl_->size - data_offset) {
        return Status::Truncated;
    }
    if (e.compressed_size > std::numeric_limits<size_t>::max()) return Status::EntryTooLarge;

    out.resize(size_t(e.compressed_size));
    if (!out.empty()) {
        file.clear();
        file.seekg(std::streamoff(data_offset));
        file.read(reinterpret_cast<char*>(out.data()), std::streamsize(out.size()));
        if (size_t(file.gcount()) != out.size()) {
            out.clear();
            return Status::ReadFailed;
        }
    }
    return Status::Ok;
}

Status inflate_raw(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_len,
                   size_t& produced) noexcept {
    produced = 0;
    if (!src || !dst) return Status::OpenFailed;
    z_stream stream{};
    // inflateInit2_ is the version-checked entry point; -MAX_WBITS selects a raw
    // DEFLATE stream with no zlib or gzip wrapper, which is what ZIP stores.
    if (inflateInit2(&stream, -MAX_WBITS) != Z_OK) return Status::InflateFailed;

    // Input and output both fit in memory, but the sizes are 64-bit at the ZIP
    // level while z_stream counters are 32-bit on most builds, so chunk them.
    Status status = Status::Ok;
    size_t in_at = 0;
    size_t out_at = 0;
    for (;;) {
        if (in_at == src_len && stream.avail_in == 0) {
            status = Status::Truncated;
            break;
        }
        if (stream.avail_in == 0) {
            const size_t chunk = std::min<size_t>(src_len - in_at, size_t(1) << 24);
            if (chunk == 0) {
                status = Status::Truncated;
                break;
            }
            stream.next_in = const_cast<Bytef*>(src + in_at);
            stream.avail_in = uInt(chunk);
            in_at += chunk;
        }
        if (out_at == dst_len && stream.avail_out == 0) {
            // Every output byte is already written; one more call confirms the
            // stream terminated instead of silently dropping a leftover block.
            Byte sink = 0;
            stream.next_out = &sink;
            stream.avail_out = 1;
            const int rc = inflate(&stream, Z_FINISH);
            if (rc == Z_STREAM_END) break;
            status = rc == Z_OK ? Status::Truncated : Status::InflateFailed;
            break;
        }
        const size_t remaining = dst_len - out_at;
        const size_t chunk = std::min<size_t>(remaining, size_t(1) << 24);
        stream.next_out = dst + out_at;
        stream.avail_out = uInt(chunk);
        const int rc = inflate(&stream, Z_NO_FLUSH);
        out_at += chunk - stream.avail_out;
        if (rc == Z_STREAM_END) break;
        if (rc == Z_BUF_ERROR) {
            // No progress possible: either the input ended early or the output
            // is exhausted while more data was still buffered.
            status = Status::Truncated;
            break;
        }
        if (rc != Z_OK) {
            status = Status::InflateFailed;
            break;
        }
    }
    inflateEnd(&stream);
    if (status != Status::Ok) return status;
    produced = out_at;
    return Status::Ok;
}

}  // namespace dexmeguviz::fast::zlib_entry
