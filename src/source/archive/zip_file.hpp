// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
#include "miniz.h"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>

namespace dexmeguviz::archive {
// miniz over a file on disk with a cap on what the directory may allocate. Opening never throws
// for a bad archive: the caller checks found and open and decides how to report it.
class ZipFile {
    std::ifstream file_;
    uint64_t used_ = 0, limit_;

public:
    mz_zip_archive zip{};
    const bool found;
    bool open = false;

    ZipFile(const std::filesystem::path& path, uint64_t size, uint64_t memory_limit)
        : file_(path, std::ios::binary), limit_(memory_limit), found(bool(file_)) {
        if (!found) return;
        zip.m_pRead = [](void* self, mz_uint64 offset, void* data, size_t count) { return static_cast<ZipFile*>(self)->read(offset, data, count); };
        zip.m_pAlloc = allocate;
        zip.m_pRealloc = reallocate;
        zip.m_pFree = release;
        zip.m_pIO_opaque = zip.m_pAlloc_opaque = this;
        open = mz_zip_reader_init(&zip, size, 0) != 0;
    }
    ~ZipFile() { if (open) mz_zip_reader_end(&zip); }
    ZipFile(const ZipFile&) = delete;
    ZipFile& operator=(const ZipFile&) = delete;
    // Bytes read; fewer than count at the end of the file or on failure.
    size_t read(uint64_t offset, void* data, size_t count) {
        if (offset > uint64_t(std::numeric_limits<std::streamoff>::max()) ||
            count > size_t(std::numeric_limits<std::streamsize>::max())) return 0;
        file_.clear();
        file_.seekg(static_cast<std::streamoff>(offset));
        if (!file_) return 0;
        file_.read(static_cast<char*>(data), static_cast<std::streamsize>(count));
        return static_cast<size_t>(file_.gcount());
    }

private:
    struct alignas(std::max_align_t) Block { size_t bytes; };

    // `prior` is what the block being replaced already holds.
    bool fits(size_t count, size_t size, size_t prior, size_t& bytes) const {
        if (size && count > SIZE_MAX / size) return false;
        bytes = count * size;
        return bytes <= SIZE_MAX - sizeof(Block) && bytes <= limit_ && used_ - prior <= limit_ - bytes;
    }
    static void* allocate(void* self, size_t count, size_t size) {
        auto& zip = *static_cast<ZipFile*>(self);
        size_t bytes = 0;
        if (!zip.fits(count, size, 0, bytes)) return nullptr;
        auto* block = static_cast<Block*>(std::malloc(sizeof(Block) + bytes));
        if (!block) return nullptr;
        block->bytes = bytes;
        zip.used_ += bytes;
        std::memset(block + 1, 0, bytes);
        return block + 1;
    }
    static void release(void* self, void* pointer) {
        if (!pointer) return;
        auto* block = static_cast<Block*>(pointer) - 1;
        static_cast<ZipFile*>(self)->used_ -= block->bytes;
        std::free(block);
    }
    static void* reallocate(void* self, void* pointer, size_t count, size_t size) {
        if (!pointer) return allocate(self, count, size);
        auto& zip = *static_cast<ZipFile*>(self);
        auto* block = static_cast<Block*>(pointer) - 1;
        const size_t prior = block->bytes;
        size_t bytes = 0;
        if (!zip.fits(count, size, prior, bytes)) return nullptr;
        auto* next = static_cast<Block*>(std::realloc(block, sizeof(Block) + bytes));
        if (!next) return nullptr;
        next->bytes = bytes;
        zip.used_ = zip.used_ - prior + bytes;
        return next + 1;
    }
};
}
