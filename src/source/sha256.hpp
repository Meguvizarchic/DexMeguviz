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
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>

// Block functions using the CPU's SHA-256 instructions are picked at run time and
// fall back to the scalar one. DMG_SHA256_NO_HW removes them (differential tests).
#if !defined(DMG_SHA256_NO_HW)
#if defined(_M_X64)||((defined(__clang__)||defined(__GNUC__))&&defined(__x86_64__))
#define DMG_SHA256_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#elif defined(__aarch64__)&&defined(__linux__)&&(defined(__clang__)||defined(__GNUC__))
#define DMG_SHA256_ARM64 1
#include <arm_neon.h>
#include <sys/auxv.h>
#endif
#endif
#if defined(_MSC_VER)&&!defined(__clang__)
#define DMG_SHA256_TARGET(features)
#else
#define DMG_SHA256_TARGET(features) __attribute__((target(features)))
#endif

namespace dexmeguviz {
namespace sha256_detail {
alignas(16) inline constexpr std::array<uint32_t,64> k = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
using Blocks=void(*)(uint32_t*,const uint8_t*,size_t);

// Original scalar implementation of the SHA-256 algorithm; not authentication.
inline void scalar(uint32_t* h,const uint8_t* p,size_t blocks){
    for(;blocks;--blocks,p+=64){
        std::array<uint32_t,64> w{};
        for(size_t i=0;i<16;++i) w[i]=(uint32_t(p[4*i])<<24)|(uint32_t(p[4*i+1])<<16)|(uint32_t(p[4*i+2])<<8)|p[4*i+3];
        for(size_t i=16;i<64;++i){
            auto s0=std::rotr(w[i-15],7)^std::rotr(w[i-15],18)^(w[i-15]>>3);
            auto s1=std::rotr(w[i-2],17)^std::rotr(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        auto a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],v=h[7];
        for(size_t i=0;i<64;++i){
            auto s1=std::rotr(e,6)^std::rotr(e,11)^std::rotr(e,25);
            auto t1=v+s1+((e&f)^((~e)&g))+k[i]+w[i];
            auto s0=std::rotr(a,2)^std::rotr(a,13)^std::rotr(a,22);
            auto t2=s0+((a&b)^(a&c)^(b&c));
            v=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=v;
    }
}
#if defined(DMG_SHA256_X86)
// The instructions keep the state as ABEF/CDGH instead of ABCD/EFGH.
DMG_SHA256_TARGET("sha,sse4.1,ssse3") inline void hardware(uint32_t* h,const uint8_t* p,size_t blocks){
    const auto swap=_mm_set_epi64x(0x0c0d0e0f08090a0bll,0x0405060700010203ll);
    auto low=_mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(h)),0xB1);
    auto cdgh=_mm_shuffle_epi32(_mm_loadu_si128(reinterpret_cast<const __m128i*>(h+4)),0x1B);
    auto abef=_mm_alignr_epi8(low,cdgh,8);cdgh=_mm_blend_epi16(cdgh,low,0xF0);
    for(;blocks;--blocks,p+=64){
        const auto abef_before=abef,cdgh_before=cdgh;__m128i w[4];
        for(size_t i=0;i<16;++i){
            auto& word=w[i&3];
            if(i<4)word=_mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p+16*i)),swap);
            else{
                const auto last=w[(i+3)&3];
                word=_mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(word,w[(i+1)&3]),_mm_alignr_epi8(last,w[(i+2)&3],4)),last);
            }
            const auto keyed=_mm_add_epi32(word,_mm_load_si128(reinterpret_cast<const __m128i*>(k.data()+4*i)));
            cdgh=_mm_sha256rnds2_epu32(cdgh,abef,keyed);
            abef=_mm_sha256rnds2_epu32(abef,cdgh,_mm_shuffle_epi32(keyed,0x0E));
        }
        abef=_mm_add_epi32(abef,abef_before);cdgh=_mm_add_epi32(cdgh,cdgh_before);
    }
    low=_mm_shuffle_epi32(abef,0x1B);cdgh=_mm_shuffle_epi32(cdgh,0xB1);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(h),_mm_blend_epi16(low,cdgh,0xF0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(h+4),_mm_alignr_epi8(cdgh,low,8));
}
inline bool hardware_available(){
    constexpr uint32_t ssse3=1u<<9,sse41=1u<<19,sha=1u<<29;
#if defined(_MSC_VER)
    int leaf[4]{};__cpuid(leaf,0);if(leaf[0]<7)return false;
    __cpuid(leaf,1);const auto features=static_cast<uint32_t>(leaf[2]);
    __cpuidex(leaf,7,0);const auto extended=static_cast<uint32_t>(leaf[1]);
#else
    unsigned a=0,b=0,c=0,d=0;if(!__get_cpuid(1,&a,&b,&c,&d))return false;const uint32_t features=c;
    if(!__get_cpuid_count(7,0,&a,&b,&c,&d))return false;const uint32_t extended=b;
#endif
    return (features&(ssse3|sse41))==(ssse3|sse41)&&(extended&sha);
}
#elif defined(DMG_SHA256_ARM64)
#if defined(__clang__)
DMG_SHA256_TARGET("sha2")
#else
DMG_SHA256_TARGET("+sha2")
#endif
inline void hardware(uint32_t* h,const uint8_t* p,size_t blocks){
    auto abcd=vld1q_u32(h),efgh=vld1q_u32(h+4);
    for(;blocks;--blocks,p+=64){
        const auto abcd_before=abcd,efgh_before=efgh;uint32x4_t w[4];
        for(size_t i=0;i<16;++i){
            auto& word=w[i&3];
            if(i<4)word=vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p+16*i)));
            else word=vsha256su1q_u32(vsha256su0q_u32(word,w[(i+1)&3]),w[(i+2)&3],w[(i+3)&3]);
            const auto keyed=vaddq_u32(word,vld1q_u32(k.data()+4*i)),previous=abcd;
            abcd=vsha256hq_u32(abcd,efgh,keyed);efgh=vsha256h2q_u32(efgh,previous,keyed);
        }
        abcd=vaddq_u32(abcd,abcd_before);efgh=vaddq_u32(efgh,efgh_before);
    }
    vst1q_u32(h,abcd);vst1q_u32(h+4,efgh);
}
// HWCAP_SHA2 of the AArch64 Linux ABI.
inline bool hardware_available(){return (getauxval(AT_HWCAP)&(1ul<<6))!=0;}
#endif
inline Blocks select(){
#if defined(DMG_SHA256_X86)||defined(DMG_SHA256_ARM64)
    static const Blocks chosen=hardware_available()?hardware:scalar;return chosen;
#else
    return scalar;
#endif
}
}
template<class String=std::string>
inline String sha256(std::span<const uint8_t> input,typename String::allocator_type allocator={},sha256_detail::Blocks blocks=sha256_detail::select()) {
    std::array<uint32_t,8> h={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    const size_t whole=input.size()/64,left=input.size()%64;
    if(whole)blocks(h.data(),input.data(),whole);
    std::array<uint8_t,128> tail{};
    for(size_t i=0;i<left;++i) tail[i]=input[whole*64+i];
    tail[left]=0x80;
    const size_t padded=left<56?64:128;
    const uint64_t bits=static_cast<uint64_t>(input.size())*8;
    for(size_t i=0;i<8;++i) tail[padded-1-i]=static_cast<uint8_t>(bits>>(8*i));
    blocks(h.data(),tail.data(),padded/64);
    constexpr char hex[]="0123456789abcdef";
    String out(allocator);out.reserve(64);
    for(auto word:h) for(int i=7;i>=0;--i) out.push_back(hex[(word>>(i*4))&15]);
    return out;
}

// sha256() needs the whole input in memory. This adds only buffering around the same block function.
class Sha256Stream {
public:
    Sha256Stream() { state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u}; }
    void update(const uint8_t* data, size_t size) {
        if (!size) return;
        total_ += size;
        if (used_) {
            const auto take = std::min<size_t>(size, block_.size() - used_);
            std::memcpy(block_.data() + used_, data, take);
            used_ += take;
            data += take;
            size -= take;
            if (used_ != block_.size()) return;
            blocks_(state_.data(), block_.data(), 1);
            used_ = 0;
        }
        if (const auto whole = size / block_.size()) {
            blocks_(state_.data(), data, whole);
            data += whole * block_.size();
            size -= whole * block_.size();
        }
        if (size) std::memcpy(block_.data(), data, size);
        used_ = size;
    }
    std::string finish() {
        const uint64_t bits = total_ * 8;
        const uint8_t pad = 0x80;
        update(&pad, 1);
        const uint8_t zero = 0;
        while (used_ != 56) update(&zero, 1);
        uint8_t length[8];
        for (unsigned i = 0; i != 8; ++i) length[7 - i] = static_cast<uint8_t>(bits >> (8 * i));
        update(length, 8);
        static const char digits[] = "0123456789abcdef";
        std::string hex;
        hex.reserve(64);
        for (const auto word : state_)
            for (int shift = 28; shift >= 0; shift -= 4) hex.push_back(digits[(word >> shift) & 0xf]);
        return hex;
    }

private:
    const sha256_detail::Blocks blocks_ = sha256_detail::select();
    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> block_{};
    size_t used_ = 0;
    uint64_t total_ = 0;
};
}
#undef DMG_SHA256_TARGET
