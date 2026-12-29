// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// The shared bounded ZIP file reader: what it refuses, what it charges and what it reads.
#include "source/archive/zip_file.hpp"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <string>
#include <vector>
using dexmeguviz::archive::ZipFile;
#define CHECK(x) do{if(!(x)){std::fprintf(stderr,"line %d: %s\n",__LINE__,#x);std::exit(1);}}while(0)

int main(int argc,char** argv){
    CHECK(argc==2);const std::filesystem::path path=argv[1];const auto size=std::filesystem::file_size(path);constexpr uint64_t plenty=1u<<20;
    uint64_t least=0;
    {
        ZipFile file(path,size,plenty);CHECK(file.found&&file.open&&mz_zip_reader_get_num_files(&file.zip)>0);
        std::vector<uint8_t> all(size_t(size)+8);CHECK(file.read(0,all.data(),size_t(size))==size&&all[0]=='P'&&all[1]=='K');
        // Reading past the end is short, and the next read still works.
        CHECK(file.read(size-1,all.data(),8)==1&&file.read(size,all.data(),1)==0&&file.read(UINT64_MAX,all.data(),1)==0&&file.read(0,all.data(),4)==4);
        auto& zip=file.zip;const auto allocate=[&](size_t count,size_t each){return zip.m_pAlloc(zip.m_pAlloc_opaque,count,each);};
        const auto grow=[&](void* p,size_t count,size_t each){return zip.m_pRealloc(zip.m_pAlloc_opaque,p,count,each);};const auto release=[&](void* p){zip.m_pFree(zip.m_pAlloc_opaque,p);};
        // Overflowing and oversized requests are refused and leave the existing block alone.
        CHECK(!allocate(SIZE_MAX,2)&&!allocate(SIZE_MAX,1)&&!allocate(size_t(plenty)+1,1));
        auto* block=static_cast<uint8_t*>(allocate(16,4));CHECK(block&&reinterpret_cast<uintptr_t>(block)%alignof(std::max_align_t)==0);for(int i=0;i<64;++i){CHECK(!block[i]);block[i]=uint8_t(i);}
        CHECK(!grow(block,SIZE_MAX,2)&&!grow(block,size_t(plenty)+1,1));for(int i=0;i<64;++i)CHECK(block[i]==i);
        block=static_cast<uint8_t*>(grow(block,4096,1));CHECK(block);for(int i=0;i<64;++i)CHECK(block[i]==i);
        // What is free can be used to the last byte, again and again: releases are credited in full.
        size_t low=0,high=size_t(plenty);while(low<high){const auto middle=low+(high-low+1)/2;void* p=allocate(middle,1);if(p){release(p);low=middle;}else high=middle-1;}
        CHECK(low>0&&low<plenty-4096);for(int i=0;i<3;++i){void* p=allocate(low,1);CHECK(p&&!allocate(1,1));release(p);}
        block=static_cast<uint8_t*>(grow(block,low+4096,1));CHECK(block&&!grow(block,low+4097,1));release(block);release(nullptr);
        void* fresh=grow(nullptr,8,1);CHECK(fresh);release(fresh);
        least=plenty-low-4096;
    }
    // The directory opens with a cap somewhat above what it keeps and never below that.
    CHECK(least>0);{ZipFile file(path,size,least-1);CHECK(file.found&&!file.open);}{ZipFile file(path,size,0);CHECK(file.found&&!file.open);}
    {ZipFile file(path,0,plenty);CHECK(file.found&&!file.open);}{ZipFile file(path,size-1,plenty);CHECK(file.found&&!file.open);}
    std::random_device random;const auto missing=std::filesystem::temp_directory_path()/("dmg-no-such-"+std::to_string(random())+".apk");
    {ZipFile file(missing,size,plenty);CHECK(!file.found&&!file.open);}
    std::printf("zip file OK, directory keeps %llu bytes\n",static_cast<unsigned long long>(least));
}
