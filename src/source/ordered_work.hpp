// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <mutex>
#include <thread>
#ifdef DMG_TEST_PREPARE_FAULTS
#include <system_error>
namespace dexmeguviz::runtime { extern std::atomic<size_t> test_prepare_workers, test_prepare_thread_limit, test_prepare_threads_started; }
#endif

namespace dexmeguviz {
inline constexpr size_t max_ordered_workers = 4;
// A limit of 0 leaves the number to the library.
inline size_t ordered_workers(size_t limit = 0) noexcept {
    const size_t most = limit ? std::min(limit, max_ordered_workers) : max_ordered_workers;
#ifdef DMG_TEST_PREPARE_FAULTS
    if (const size_t forced = runtime::test_prepare_workers) return std::min(forced, most);
#endif
    return std::min<size_t>(most, std::thread::hardware_concurrency());
}
struct FirstFailure {
    size_t index;
    std::exception_ptr error;
};
// Runs work(0..count-1) on up to min(workers, count) threads including the caller; all of them have
// ended on return. Indices are claimed in order, so everything before the returned index
// has finished. The index is `count` when nothing failed.
template <class Work>
FirstFailure run_ordered(size_t count, size_t workers, const Work& work) {
    std::atomic<size_t> next{0}, failed{count};
    std::mutex mutex;
    std::exception_ptr error;
    const auto loop = [&]() noexcept {
        for (size_t i; (i = next.fetch_add(1)) < failed.load();)
            try { work(i); }
            catch (...) {
                std::lock_guard<std::mutex> lock(mutex);
                if (i < failed.load()) { failed = i; error = std::current_exception(); }
            }
    };
    std::array<std::thread, max_ordered_workers - 1> threads;
    const size_t useful = std::min(workers, count);
    const size_t extra = std::min(useful ? useful - 1 : 0, threads.size());
    // Threads that cannot be started only leave more work to the others.
    try {
        for (size_t i = 0; i < extra; ++i) {
#ifdef DMG_TEST_PREPARE_FAULTS
            if (i >= runtime::test_prepare_thread_limit) throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));
#endif
            threads[i] = std::thread(loop);
#ifdef DMG_TEST_PREPARE_FAULTS
            ++runtime::test_prepare_threads_started;
#endif
        }
    } catch (...) {}
    loop();
    for (auto& thread : threads) if (thread.joinable()) thread.join();
    return {failed.load(), error};
}
}
