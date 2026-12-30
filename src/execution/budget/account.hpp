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
#include <cstdio>
#include <exception>
#include <memory>
#include <memory_resource>
#include <new>

namespace dexmeguviz {
#ifdef DMG_TEST_ALLOC_FAILURES
inline thread_local int64_t test_allocations_left=-1;
inline void test_fail_allocation_after(int64_t count)noexcept{test_allocations_left=count;}
inline thread_local bool test_fail_blocks=false;
inline thread_local uint64_t test_block_bytes=0;
inline std::atomic<int64_t> test_live_blocks{0};  // Blocks may go back on another thread.
#endif
enum class MemoryKind : uint32_t { source, facts, scratch, query, result, control, count };
struct BudgetExceeded final : std::bad_alloc {
    char detail[256]="engine owned allocation budget exceeded";
    BudgetExceeded()noexcept=default;
    BudgetExceeded(const char* kind,uint64_t requested,uint64_t used,uint64_t source,uint64_t facts)noexcept{
        std::snprintf(detail,sizeof(detail),"engine budget exceeded: kind=%s requested=%llu owned=%llu source=%llu facts=%llu",
            kind,static_cast<unsigned long long>(requested),static_cast<unsigned long long>(used),static_cast<unsigned long long>(source),static_cast<unsigned long long>(facts));
    }
    const char* what() const noexcept override { return detail; }
};
class Account {
public:
    explicit Account(uint64_t limit,uint64_t borrowed_limit) : limit_(limit),borrowed_limit_(borrowed_limit) {}
    void reserve(uint64_t bytes,MemoryKind kind) {
        uint64_t current=total_.load(std::memory_order_relaxed);
        do { if(bytes>limit_-current) {
            constexpr const char* names[]={"source","facts","scratch","query","result","control"};
            throw BudgetExceeded(names[static_cast<size_t>(kind)],bytes,current,category(MemoryKind::source),category(MemoryKind::facts));
        } }
        while(!total_.compare_exchange_weak(current,current+bytes,std::memory_order_acq_rel));
        categories_[static_cast<size_t>(kind)].fetch_add(bytes,std::memory_order_relaxed);
        uint64_t peak=peak_.load(std::memory_order_relaxed);
        while(peak<current+bytes&&!peak_.compare_exchange_weak(peak,current+bytes,std::memory_order_relaxed)){}
    }
    void release(uint64_t bytes,MemoryKind kind) noexcept {
        categories_[static_cast<size_t>(kind)].fetch_sub(bytes,std::memory_order_relaxed);
        total_.fetch_sub(bytes,std::memory_order_release);
    }
    void reserve_borrowed(uint64_t bytes) {
        uint64_t current=borrowed_.load(std::memory_order_relaxed);
        do { if(bytes>borrowed_limit_-current) throw BudgetExceeded(); }
        while(!borrowed_.compare_exchange_weak(current,current+bytes,std::memory_order_acq_rel));
    }
    void release_borrowed(uint64_t bytes) noexcept { borrowed_.fetch_sub(bytes,std::memory_order_release); }
    uint64_t total() const noexcept { return total_.load(std::memory_order_acquire); }
    uint64_t peak() const noexcept { return peak_.load(std::memory_order_acquire); }
    uint64_t borrowed() const noexcept { return borrowed_.load(std::memory_order_acquire); }
    uint64_t category(MemoryKind kind) const noexcept { return categories_[static_cast<size_t>(kind)].load(std::memory_order_acquire); }
private:
    uint64_t limit_,borrowed_limit_;
    std::atomic<uint64_t> total_{0},peak_{0},borrowed_{0};
    std::array<std::atomic<uint64_t>,static_cast<size_t>(MemoryKind::count)> categories_{};
};
inline void test_allocation_point() {
#ifdef DMG_TEST_ALLOC_FAILURES
    if(test_allocations_left>=0&&test_allocations_left--==0)throw std::bad_alloc();
#endif
}
inline void* allocate_owned(size_t bytes,size_t alignment) {
    test_allocation_point();
    return std::pmr::new_delete_resource()->allocate(bytes,alignment);
}
class AccountResource final : public std::pmr::memory_resource {
public:
    AccountResource(Account& account,MemoryKind kind):account_(account),kind_(kind){}
private:
    Account& account_;MemoryKind kind_;
    void* do_allocate(size_t bytes,size_t alignment) override {
        account_.reserve(bytes,kind_);
        try { return allocate_owned(bytes,alignment); }
        catch(...) { account_.release(bytes,kind_);throw; }
    }
    void do_deallocate(void* p,size_t bytes,size_t alignment) override {
        std::pmr::new_delete_resource()->deallocate(p,bytes,alignment);
        account_.release(bytes,kind_);
    }
    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override { return this==&other; }
};
// For many small allocations of one thread at a time: takes advances from the account instead of
// touching its shared counters each time. When an advance does not fit, the unused part goes back
// first, so limits and errors are those of exact accounting. At most 2*advance is held unused.
// Small allocations are carved from fixed blocks, which only go back when the resource ends: it must
// outlive its containers. The account sees requested bytes, as for the system allocator's own overhead.
class CreditResource final : public std::pmr::memory_resource {
public:
    static constexpr uint64_t advance=64u*1024u;
    static constexpr size_t block_bytes=64u*1024u,small_bytes=1024;  // All but the newest block waste less than small_bytes at their end.
    CreditResource(Account& account,MemoryKind kind):account_(account),kind_(kind){}
    CreditResource(const CreditResource&)=delete;CreditResource& operator=(const CreditResource&)=delete;
    ~CreditResource() {
        settle();
        while(blocks_) {
            auto* block=blocks_;blocks_=block->next;std::pmr::new_delete_resource()->deallocate(block,block->bytes,alignof(Block));
#ifdef DMG_TEST_ALLOC_FAILURES
            --test_live_blocks;
#endif
        }
    }
    // For small inputs, which would leave most of a block empty, and for parsers that drop much of what they
    // decode: both would hold memory the account does not see. Too late once there is a block.
    void without_blocks() noexcept { if(!blocks_)small_=0; }
    void settle() noexcept { if(credit_)account_.release(credit_,kind_);credit_=0; }
private:
    struct alignas(std::max_align_t) Block {Block* next;size_t bytes;};
    Account& account_;MemoryKind kind_;uint64_t credit_=0;
    size_t small_=small_bytes;Block* blocks_=nullptr;size_t used_=0;  // used_ counts from the start of the newest block.
    bool carved(size_t bytes,size_t alignment) const noexcept { return small_&&bytes<=small_&&alignment<=alignof(Block); }
    void* carve(size_t bytes,size_t alignment) {
        test_allocation_point();
        auto at=(used_+alignment-1)&~(alignment-1);
        if(!blocks_||at+bytes>blocks_->bytes) {
            auto size=block_bytes;void* memory=nullptr;
            try {
#ifdef DMG_TEST_ALLOC_FAILURES
                if(test_fail_blocks)throw std::bad_alloc();
#endif
                memory=std::pmr::new_delete_resource()->allocate(size,alignof(Block));
            }
            catch(const std::bad_alloc&) { size=sizeof(Block)+bytes;memory=std::pmr::new_delete_resource()->allocate(size,alignof(Block)); }
            blocks_=::new(memory) Block{blocks_,size};at=sizeof(Block);
#ifdef DMG_TEST_ALLOC_FAILURES
            test_block_bytes+=size;++test_live_blocks;
#endif
        }
        used_=at+bytes;return reinterpret_cast<std::byte*>(blocks_)+at;
    }
    void take(uint64_t bytes) {
        if(credit_<bytes) {
            const auto more=std::max(advance,bytes-credit_);
            try { account_.reserve(more,kind_);credit_+=more; }
            catch(const BudgetExceeded&) { settle();account_.reserve(bytes,kind_);credit_=bytes; }
        }
        credit_-=bytes;
    }
    void give(uint64_t bytes) noexcept {
        credit_+=bytes;
        if(credit_>2*advance) { account_.release(credit_-advance,kind_);credit_=advance; }
    }
    void* do_allocate(size_t bytes,size_t alignment) override {
        take(bytes);
        try { return carved(bytes,alignment)?carve(bytes,alignment):allocate_owned(bytes,alignment); }
        catch(...) { give(bytes);throw; }
    }
    void do_deallocate(void* p,size_t bytes,size_t alignment) override {
        if(!carved(bytes,alignment))std::pmr::new_delete_resource()->deallocate(p,bytes,alignment);
        give(bytes);
    }
    bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override { return this==&other; }
};
// Account object lifetime is held by the containing Source/Query/Result/Job.
class Charge {
public:
    Charge(Account& account,uint64_t bytes,MemoryKind kind):account_(&account),bytes_(bytes),kind_(kind){account_->reserve(bytes_,kind_);}
    Charge(const Charge&)=delete;Charge& operator=(const Charge&)=delete;
    ~Charge(){account_->release(bytes_,kind_);}
private:
    Account* account_;uint64_t bytes_;MemoryKind kind_;
};
}
