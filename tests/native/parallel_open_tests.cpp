// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// Opening the DEX entries of one APK on several threads must be indistinguishable from
// the one-by-one loop: same sources, same identities, same first error, no leaked budget.
#include "dexmeguviz/dexmeguviz.h"
#include "execution/budget/account.hpp"
#include "execution/reference/evaluate.hpp"
#include "facts/method_facts.hpp"
#include "format/reader.hpp"
#include "query/reflection_flags.hpp"
#include "source/sha256.hpp"
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <optional>
#include <random>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <share.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace dexmeguviz::runtime {
extern std::atomic<size_t> test_prepare_workers,test_prepare_thread_limit,test_prepare_fault_entry,test_prepare_threads_started,test_prepare_block_minimum;
extern std::atomic<bool> test_prepare_fault_budget;
}
using namespace dexmeguviz;
using namespace dexmeguviz::runtime;

#define CHECK(x) do{if(!(x)){std::fprintf(stderr,"line %d: %s\n",__LINE__,#x);std::exit(1);}}while(0)

namespace {
using Bytes=std::vector<uint8_t>;

Bytes load(const char* path){
    std::ifstream file(path,std::ios::binary);CHECK(file);
    Bytes bytes{std::istreambuf_iterator<char>(file),{}};CHECK(bytes.size()>=112);return bytes;
}
uint32_t crc32(const Bytes& bytes){
    uint32_t crc=~0u;
    for(const auto b:bytes){crc^=b;for(int i=0;i<8;++i)crc=(crc>>1)^(0xedb88320u&(0u-(crc&1u)));}
    return ~crc;
}
void put(Bytes& out,uint32_t value,int size){for(int i=0;i<size;++i)out.push_back(uint8_t(value>>(8*i)));}

std::string entry_name(size_t index){return index?"classes"+std::to_string(index+1)+".dex":"classes.dex";}

// One fixed-Huffman block of literals: a small valid DEFLATE stream without a compressor.
Bytes deflated(const Bytes& data){
    Bytes out;uint32_t pending=0;int bits=0;
    const auto bit=[&](uint32_t value){pending|=value<<bits;if(++bits==8){out.push_back(uint8_t(pending));pending=0;bits=0;}};
    const auto code=[&](uint32_t value,int length){while(length--)bit((value>>length)&1u);};
    bit(1);bit(1);bit(0);
    for(const uint32_t value:data)value<144?code(0x30+value,8):code(0x190+value-144,9);
    code(0,7);while(bits)bit(0);
    return out;
}
Bytes make_apk(const std::vector<Bytes>& dexes,bool compress=false){
    Bytes out,directory;
    for(size_t i=0;i<dexes.size();++i){
        const auto name=entry_name(i);const auto& dex=dexes[i];const auto body=compress?deflated(dex):dex;
        const auto crc=crc32(dex),size=uint32_t(dex.size()),at=uint32_t(out.size());
        const auto common=[&](Bytes& to){
            put(to,20,2);put(to,0,2);put(to,compress?8:0,2);put(to,0,2);put(to,33,2);
            put(to,crc,4);put(to,uint32_t(body.size()),4);put(to,size,4);put(to,uint32_t(name.size()),2);put(to,0,2);
        };
        put(out,0x04034b50,4);common(out);out.insert(out.end(),name.begin(),name.end());out.insert(out.end(),body.begin(),body.end());
        put(directory,0x02014b50,4);put(directory,20,2);common(directory);
        put(directory,0,2);put(directory,0,2);put(directory,0,2);put(directory,0,4);put(directory,at,4);
        directory.insert(directory.end(),name.begin(),name.end());
    }
    const auto at=uint32_t(out.size()),count=uint32_t(dexes.size());
    out.insert(out.end(),directory.begin(),directory.end());
    put(out,0x06054b50,4);put(out,0,2);put(out,0,2);put(out,count,2);put(out,count,2);
    put(out,uint32_t(directory.size()),4);put(out,at,4);put(out,0,2);
    return out;
}

struct Engine {
    dmg_engine* p=nullptr;uint64_t base=0;
    explicit Engine(uint64_t owned=256u<<20){
        dmg_engine_options options{};options.struct_size=sizeof(options);options.abi_version=DMG_ABI_VERSION;
        options.owned_bytes_limit=owned;options.borrowed_bytes_limit=1u<<20;options.max_source_bytes=16u<<20;options.max_jobs=4;
        dmg_error error{};const auto status=dmg_engine_create(&options,&p,&error);
        if(status!=DMG_OK)std::fprintf(stderr,"engine: %d %s\n",int(status),error.message);
        CHECK(status==DMG_OK);base=stats().owned_bytes;
    }
    ~Engine(){dmg_engine_release(p);}
    // The engine handle itself is charged, so an idle engine owns what it did when created.
    bool idle()const{const auto s=stats();return s.owned_bytes==base&&!s.source_bytes&&!s.fact_bytes&&!s.scratch_bytes&&!test_live_blocks;}
    dmg_engine_stats stats()const{dmg_engine_stats s{};CHECK(dmg_engine_get_stats(p,&s)==DMG_OK);return s;}
};

struct Outcome {
    dmg_status status=DMG_OK;uint64_t offset=0;std::string message,identity;
    bool operator==(const Outcome&)const=default;
};

// identity covers the digest of every input and order, entry names, digests, IDs and counts of every source.
Outcome collect(Outcome out,dmg_snapshot* snapshot,const dmg_error& error,size_t per_input=SIZE_MAX,bool verified=false){
    if(out.status!=DMG_OK){CHECK(!snapshot);out.offset=error.offset;out.message=error.message;return out;}
    CHECK(snapshot);
    dmg_snapshot_overview overview{};CHECK(dmg_snapshot_get_overview(snapshot,&overview)==DMG_OK);out.identity=overview.snapshot_id;
    dmg_input_info input{};
    for(uint32_t i=0;dmg_snapshot_get_input_info(snapshot,i,&input)==DMG_OK;++i){
        CHECK((input.expected_digest_verified!=0)==verified&&input.container_metadata_checked==1);
        for(const char* text:{input.slot_key,input.source_sha256,input.content_id}){out.identity+='|';out.identity+=text;}
        out.identity+='|'+std::to_string(input.input_bytes);
    }
    dmg_source_info info{};
    for(uint32_t i=0;dmg_snapshot_get_source_info(snapshot,i,&info)==DMG_OK;++i){
        CHECK(info.source_index==i&&info.archive_entry_name==entry_name(i%per_input)&&info.crc_verified==1);
        out.identity+='\n';out.identity+=info.archive_entry_name;
        for(const char* text:{info.dex.source_sha256,info.dex.content_id,info.dex.occurrence_id,info.logical_dex_id,info.archive_sha256}){out.identity+='|';out.identity+=text;}
        for(const uint64_t value:{uint64_t(info.dex.string_count),uint64_t(info.dex.class_count),uint64_t(info.dex.method_def_count),info.dex.source_bytes})out.identity+='|'+std::to_string(value);
    }
    dmg_snapshot_release(snapshot);return out;
}

Outcome open(const Engine& engine,const Bytes& apk,int64_t fail_allocation=-1,bool* injected=nullptr){
    dmg_source_spec input{sizeof(dmg_source_spec),DMG_ABI_VERSION,DMG_INPUT_APK,0,apk.data(),apk.size(),"base","base",nullptr};
    dmg_source_set_options options{sizeof(dmg_source_set_options),DMG_ABI_VERSION,"parallel",1,64,64u<<20};
    dmg_snapshot* snapshot=nullptr;dmg_error error{};Outcome out;
    test_fail_allocation_after(fail_allocation);
    out.status=dmg_snapshot_open_sources(engine.p,&input,1,&options,&snapshot,&error);
    if(injected)*injected=test_allocations_left<0;
    test_fail_allocation_after(-1);
    return collect(std::move(out),snapshot,error);
}

bool matches(const Outcome& got,const Outcome& expected){
    if(got==expected)return true;
    for(const auto* x:{&got,&expected})std::fprintf(stderr,"%s status=%d offset=%llu message=%s\n%s\n",x==&got?"got":"expected",int(x->status),static_cast<unsigned long long>(x->offset),x->message.c_str(),x->identity.c_str());
    return false;
}

struct TempFile {
    std::filesystem::path path;int file=-1;uint64_t size=0;
    explicit TempFile(const Bytes& bytes):size(bytes.size()){
        std::random_device random;
        path=std::filesystem::temp_directory_path()/("dmg-parallel-open-"+std::to_string(random())+"-"+std::to_string(random())+".apk");
        {std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<const char*>(bytes.data()),std::streamsize(bytes.size()));CHECK(out.good());}
#ifdef _WIN32
        CHECK(_wsopen_s(&file,path.c_str(),_O_RDONLY|_O_BINARY,_SH_DENYNO,0)==0);
#else
        file=::open(path.c_str(),O_RDONLY);
#endif
        CHECK(file>=0);
    }
    TempFile(const TempFile&)=delete;
    TempFile& operator=(const TempFile&)=delete;
    ~TempFile(){
#ifdef _WIN32
        _close(file);
#else
        ::close(file);
#endif
        std::error_code ignored;std::filesystem::remove(path,ignored);
    }
};
Outcome open_fds(const Engine& engine,const std::vector<const TempFile*>& files,size_t per_input=SIZE_MAX,const char* digest=nullptr,int64_t fail_allocation=-1,bool* injected=nullptr){
    const char* const slots[]={"base","split"};CHECK(files.size()<=2);
    std::vector<dmg_apk_fd_spec_v1> inputs;
    for(size_t i=0;i<files.size();++i)inputs.push_back({sizeof(dmg_apk_fd_spec_v1),DMG_ABI_VERSION,files[i]->file,0,0,files[i]->size,slots[i],slots[i],digest});
    dmg_apk_fd_options_v1 options{sizeof(options),DMG_ABI_VERSION,"parallel",1,64,16u<<20,32u<<20,16u<<20,64u<<20,1000,0,1u<<20,1u<<20};
    dmg_snapshot* snapshot=nullptr;dmg_error error{};Outcome out;
    test_fail_allocation_after(fail_allocation);
    out.status=dmg_snapshot_open_apk_fds_v1(engine.p,inputs.data(),uint32_t(inputs.size()),&options,&snapshot,&error);
    if(injected)*injected=test_allocations_left<0;
    test_fail_allocation_after(-1);
    return collect(std::move(out),snapshot,error,per_input,digest!=nullptr);
}

struct Mode {
    explicit Mode(size_t workers,size_t threads=SIZE_MAX,size_t fault=SIZE_MAX,bool over_budget=false){test_prepare_fault_budget=over_budget;test_prepare_workers=workers;test_prepare_thread_limit=threads;test_prepare_fault_entry=fault;}
    ~Mode(){test_prepare_fault_budget=false;test_prepare_workers=0;test_prepare_thread_limit=SIZE_MAX;test_prepare_fault_entry=SIZE_MAX;}
};
Outcome serial(const Engine& engine,const Bytes& apk){Mode mode(1);return open(engine,apk);}

void same_result(const std::vector<Bytes>& dexes){
    Engine engine;
    for(size_t count:{size_t(1),size_t(2),size_t(3),dexes.size()}){
        const auto apk=make_apk({dexes.begin(),dexes.begin()+std::ptrdiff_t(count)});
        const auto expected=serial(engine,apk);CHECK(expected.status==DMG_OK);
        CHECK(size_t(std::count(expected.identity.begin(),expected.identity.end(),'\n'))==count);
        for(int repeat=0;repeat<10;++repeat)for(size_t threads:{size_t(0),size_t(1),size_t(2),SIZE_MAX}){
            Mode mode(4,threads);CHECK(open(engine,apk)==expected);CHECK(engine.idle());
        }
        CHECK(open(engine,apk)==expected);
    }
}

void first_error(const std::vector<Bytes>& dexes){
    Engine engine;
    const auto last=dexes.size()-1;
    for(const auto& bad:std::vector<std::vector<size_t>>{{0},{last},{3,7},{7,3,last},{0,1,2,3}}){
        auto broken=dexes;size_t first=last;
        for(const auto i:bad){
            first=std::min(first,i);
            if(i%2)broken[i][32]^=1;else broken[i][0]^=1;
        }
        const auto apk=make_apk(broken);const auto expected=serial(engine,apk);
        CHECK(expected.status!=DMG_OK&&expected.message.starts_with("DEX entry "+entry_name(first)+": "));
        for(int repeat=0;repeat<20;++repeat)for(size_t threads:{size_t(0),size_t(1),SIZE_MAX}){
            Mode mode(4,threads);CHECK(open(engine,apk)==expected);CHECK(engine.idle());
        }
        for(size_t i=0;i<=last;++i){Mode mode(4,SIZE_MAX,i,true);CHECK(open(engine,apk)==expected);CHECK(engine.idle());}
        // An allocation failure is reported unless an earlier entry already decides the result.
        if(first>0){Mode mode(4,SIZE_MAX,first-1);CHECK(open(engine,apk).status==DMG_OUT_OF_MEMORY);CHECK(engine.idle());}
        if(first<last){Mode mode(4,SIZE_MAX,first+1);CHECK(open(engine,apk)==expected);CHECK(engine.idle());}
    }
}

void budget(const std::vector<Bytes>& dexes){
    const auto apk=make_apk(dexes);
    uint64_t low=0,high=0;Outcome expected;
    {Engine engine;expected=serial(engine,apk);CHECK(expected.status==DMG_OK);high=engine.stats().peak_owned_bytes;}
    const auto parallel_peak=[&]{Engine engine;Mode mode(4);CHECK(open(engine,apk)==expected);return engine.stats().peak_owned_bytes;}();
    low=high/4;
    while(low+1<high){
        const auto middle=low+(high-low)/2;Engine engine(middle);const auto got=serial(engine,apk);
        CHECK(got.status==DMG_OK||got.status==DMG_BUDGET_EXCEEDED);(got.status==DMG_OK?high:low)=middle;
    }
    // Running out of budget at any entry falls back to the serial loop.
    for(size_t i=0;i<dexes.size();++i){Engine engine(high);Mode mode(4,SIZE_MAX,i,true);CHECK(open(engine,apk)==expected);CHECK(engine.idle());}
    // Whatever the serial loop can open, the threads can open too, down to the last byte.
    size_t rejected=0;
    for(int repeat=0;repeat<10;++repeat){
        for(uint64_t extra:{uint64_t(0),uint64_t(1),uint64_t(64),uint64_t(1024),uint64_t(16384),uint64_t(65536)}){
            Engine engine(high+extra);Mode mode(4);CHECK(open(engine,apk)==expected);CHECK(engine.idle());
        }
        for(int part=5;part<10;++part){
            Engine engine(high*uint64_t(part)/10);Mode mode(4);const auto got=open(engine,apk);
            CHECK(got==expected||got.status==DMG_BUDGET_EXCEEDED);CHECK(engine.idle());rejected+=got.status!=DMG_OK;
        }
    }
    CHECK(rejected);
    std::printf("serial minimum=%llu parallel peak=%llu rejected=%zu\n",static_cast<unsigned long long>(high),static_cast<unsigned long long>(parallel_peak),rejected);
}

void allocation_failures(const std::vector<Bytes>& dexes){
    const auto apk=make_apk({dexes.begin(),dexes.begin()+3});Engine engine;const auto expected=serial(engine,apk);
    // Unpacking reports a failed allocation as an exhausted quota, with or without threads.
    std::vector<Outcome> unpacking;
    const auto allowed=[&](const Outcome& got){
        return got==expected||got.status==DMG_OUT_OF_MEMORY||std::find(unpacking.begin(),unpacking.end(),got)!=unpacking.end();
    };
    // Visits every allocation of the calling thread. Unpacking ahead recovers from a failure,
    // so only a countdown that was not used up marks the end.
    const auto sweep=[&](size_t workers,const auto& check){
        for(int64_t at=0;;++at){
            CHECK(at<100000);bool injected=false;Mode mode(workers,0);const auto got=open(engine,apk,at,&injected);CHECK(engine.idle());
            if(!injected){CHECK(got==expected);return at;}
            check(got);
        }
    };
    const auto serial_count=sweep(1,[&](const Outcome& got){
        CHECK(got.status==DMG_OUT_OF_MEMORY||got.status==DMG_BUDGET_EXCEEDED);
        if(got.status==DMG_BUDGET_EXCEEDED&&std::find(unpacking.begin(),unpacking.end(),got)==unpacking.end())unpacking.push_back(got);
    });
    size_t recovered=0;
    const auto count=sweep(4,[&](const Outcome& got){CHECK(allowed(got));recovered+=got==expected;});
    CHECK(serial_count>3&&count>3&&!unpacking.empty()&&recovered>0);
    // With helper threads the calling thread may finish before its countdown does.
    for(int64_t i=0;i<count;++i){Mode mode(4);CHECK(allowed(open(engine,apk,i)));CHECK(engine.idle());}
    for(size_t entry=0;entry<3;++entry){Mode mode(4,SIZE_MAX,entry);CHECK(open(engine,apk).status==DMG_OUT_OF_MEMORY);CHECK(engine.idle());}
    CHECK(open(engine,apk)==expected);
    std::printf("allocation points serial=%lld parallel=%lld recovered=%zu\n",static_cast<long long>(serial_count),static_cast<long long>(count),recovered);
}

// Android opens installed APKs through descriptors, which has its own call to the parallel step.
void descriptors(const std::vector<Bytes>& dexes){
    Engine engine;const auto last=dexes.size()-1;
    const auto every_mode=[&](const std::vector<const TempFile*>& files,const Outcome& expected,size_t per_input){
        for(size_t threads:{size_t(0),size_t(1),size_t(2),SIZE_MAX}){Mode mode(4,threads);CHECK(matches(open_fds(engine,files,per_input),expected));CHECK(engine.idle());}
        for(size_t i=0;i<=last;++i){Mode mode(4,SIZE_MAX,i,true);CHECK(matches(open_fds(engine,files,per_input),expected));CHECK(engine.idle());}
    };
    const auto apk=make_apk(dexes);const TempFile good(apk);
    const auto expected=serial(engine,apk);CHECK(expected.status==DMG_OK);every_mode({&good},expected,SIZE_MAX);
    {Mode mode(4,SIZE_MAX,2);CHECK(open_fds(engine,{&good}).status==DMG_OUT_OF_MEMORY);CHECK(engine.idle());}
    const auto pair=[&]{Mode mode(1);return open_fds(engine,{&good,&good},dexes.size());}();
    CHECK(pair.status==DMG_OK&&size_t(std::count(pair.identity.begin(),pair.identity.end(),'\n'))==2*dexes.size());
    every_mode({&good,&good},pair,dexes.size());

    auto broken=dexes;broken[7][32]^=1;broken[4][0]^=1;
    const auto bad_apk=make_apk(broken);const TempFile bad(bad_apk);
    const auto error=serial(engine,bad_apk);CHECK(error.status!=DMG_OK&&error.message.starts_with("DEX entry "+entry_name(4)+": "));
    every_mode({&bad},error,SIZE_MAX);every_mode({&good,&bad},error,dexes.size());
}

// The APK is hashed by the extracting threads unless the caller expects a digest, which is compared first.
void descriptor_digest(const std::vector<Bytes>& dexes){
    const auto apk=make_apk(dexes);const TempFile good(apk);const auto digest=sha256<std::string>(apk);const std::string wrong(64,'0');
    uint64_t low=0,high=0;Outcome expected;
    {Engine engine;Mode mode(1);expected=open_fds(engine,{&good});CHECK(expected.status==DMG_OK&&expected.identity.find(digest)!=std::string::npos);high=engine.stats().peak_owned_bytes;}
    auto damaged=apk;damaged[30+entry_name(0).size()+40]^=1;auto cut=apk;cut.resize(cut.size()-1);
    const TempFile bad_crc(damaged),truncated(cut);
    Engine engine;const auto mismatch=[&]{Mode mode(1);return open_fds(engine,{&good},SIZE_MAX,wrong.c_str());}();CHECK(mismatch.status==DMG_SOURCE_MISMATCH);
    for(size_t threads:{size_t(0),size_t(1),size_t(2),SIZE_MAX}){
        Mode mode(4,threads);
        for(int repeat=0;repeat<10;++repeat)for(const char* given:{static_cast<const char*>(nullptr),digest.c_str()})CHECK(matches(open_fds(engine,{&good},SIZE_MAX,given),expected));
        CHECK(matches(open_fds(engine,{&good},SIZE_MAX,wrong.c_str()),mismatch));CHECK(engine.idle());
    }
    for(const auto* file:{&bad_crc,&truncated}){
        const auto own=sha256<std::string>(file==&bad_crc?damaged:cut);
        const auto error=[&]{Mode mode(1);return open_fds(engine,{file});}();CHECK(error.status==DMG_CORRUPT_INPUT);
        for(size_t threads:{size_t(0),size_t(1),size_t(2),SIZE_MAX}){
            Mode mode(4,threads);
            for(int repeat=0;repeat<10;++repeat)for(const char* given:{static_cast<const char*>(nullptr),own.c_str()})CHECK(matches(open_fds(engine,{file},SIZE_MAX,given),error));
            CHECK(matches(open_fds(engine,{file},SIZE_MAX,digest.c_str()),mismatch));CHECK(engine.idle());
        }
    }
    low=high/4;
    while(low+1<high){
        const auto middle=low+(high-low)/2;Engine limited(middle);Mode mode(1);const auto got=open_fds(limited,{&good});
        CHECK(got.status==DMG_OK||got.status==DMG_BUDGET_EXCEEDED);(got.status==DMG_OK?high:low)=middle;
    }
    for(int repeat=0;repeat<20;++repeat){
        {Engine limited(high);Mode mode(4);CHECK(matches(open_fds(limited,{&good}),expected));CHECK(limited.idle());}
        {Engine limited(high*3/4);Mode mode(4);const auto got=open_fds(limited,{&good});CHECK(got==expected||got.status==DMG_BUDGET_EXCEEDED);CHECK(limited.idle());}
    }
    const auto small_apk=make_apk({dexes.begin(),dexes.begin()+3});const TempFile small(small_apk);const auto want=open_fds(engine,{&small});CHECK(want.status==DMG_OK);
    const auto allowed=[&](const Outcome& got){return got==want||got.status==DMG_OUT_OF_MEMORY||got.status==DMG_BUDGET_EXCEEDED;};
    int64_t count=0;
    for(bool injected=true;injected;++count){
        CHECK(count<100000);Mode mode(4,0);const auto got=open_fds(engine,{&small},SIZE_MAX,nullptr,count,&injected);
        CHECK(allowed(got)&&(injected||got==want));CHECK(engine.idle());
    }
    CHECK(count>3);
    for(int64_t i=0;i<count;++i){Mode mode(4);CHECK(allowed(open_fds(engine,{&small},SIZE_MAX,nullptr,i)));CHECK(engine.idle());}
    CHECK(open_fds(engine,{&small})==want);
    // Extracting and parsing each use at most one thread per DEX, the caller included; the hash adds none.
    for(size_t n:{size_t(1),size_t(2),size_t(3),size_t(4),size_t(5)}){
        const auto bytes=make_apk({dexes.begin(),dexes.begin()+std::ptrdiff_t(n)});const TempFile file(bytes);const auto own=sha256<std::string>(bytes);
        const auto serial_open=[&]{Mode mode(1);test_prepare_threads_started=0;return open_fds(engine,{&file});}();CHECK(serial_open.status==DMG_OK&&test_prepare_threads_started==0);
        for(const char* given:{static_cast<const char*>(nullptr),own.c_str()}){
            Mode mode(4);test_prepare_threads_started=0;CHECK(matches(open_fds(engine,{&file},SIZE_MAX,given),serial_open));
            CHECK(test_prepare_threads_started==2*(std::min(n,size_t(4))-1));CHECK(engine.idle());
        }
    }
    std::printf("descriptor minimum=%llu allocation points=%lld\n",static_cast<unsigned long long>(high),static_cast<long long>(count));
}

// Inputs of one call are independent: each may name a digest, sit inside a larger file or hold no DEX.
void descriptor_inputs(const std::vector<Bytes>& dexes){
    struct Input {const TempFile* file;uint64_t offset,length;const char* digest;bool no_dex=false;};
    struct Seen {dmg_status status=DMG_OK;std::string text;bool operator==(const Seen&)const=default;};
    Engine engine;
    const auto open_inputs=[&](const std::vector<Input>& inputs){
        const char* const slots[]={"base","split","assets"};CHECK(inputs.size()<=3);std::vector<dmg_apk_fd_spec_v1> specs;
        for(size_t i=0;i<inputs.size();++i)specs.push_back({sizeof(dmg_apk_fd_spec_v1),DMG_ABI_VERSION,inputs[i].file->file,inputs[i].no_dex?1u:0u,inputs[i].offset,inputs[i].length,slots[i],slots[i],inputs[i].digest});
        dmg_apk_fd_options_v1 options{sizeof(options),DMG_ABI_VERSION,"parallel",1,64,16u<<20,32u<<20,16u<<20,64u<<20,1000,0,1u<<20,1u<<20};
        dmg_snapshot* snapshot=nullptr;dmg_error error{};Seen seen;
        seen.status=dmg_snapshot_open_apk_fds_v1(engine.p,specs.data(),uint32_t(specs.size()),&options,&snapshot,&error);
        if(seen.status!=DMG_OK){CHECK(!snapshot);seen.text=std::to_string(error.offset)+" "+error.message;return seen;}
        dmg_snapshot_overview overview{};CHECK(dmg_snapshot_get_overview(snapshot,&overview)==DMG_OK&&overview.input_count==inputs.size());seen.text=overview.snapshot_id;
        dmg_input_info info{};
        for(uint32_t i=0;i<inputs.size();++i){CHECK(dmg_snapshot_get_input_info(snapshot,i,&info)==DMG_OK&&(info.expected_digest_verified!=0)==(inputs[i].digest!=nullptr));seen.text+='|';seen.text+=info.source_sha256;seen.text+='|';seen.text+=info.content_id;seen.text+='|'+std::to_string(info.source_count);}
        dmg_source_info source{};
        for(uint32_t i=0;dmg_snapshot_get_source_info(snapshot,i,&source)==DMG_OK;++i){seen.text+='|';seen.text+=source.dex.occurrence_id;seen.text+='|';seen.text+=source.archive_sha256;}
        dmg_snapshot_release(snapshot);return seen;
    };
    const auto every_mode=[&](const std::vector<Input>& inputs,dmg_status status){
        const auto expected=[&]{Mode mode(1);return open_inputs(inputs);}();CHECK(expected.status==status);
        for(int repeat=0;repeat<5;++repeat)for(size_t threads:{size_t(0),size_t(1),SIZE_MAX}){Mode mode(4,threads);CHECK(open_inputs(inputs)==expected);CHECK(engine.idle());}
        return expected;
    };
    const auto whole=[](const TempFile& file,const char* digest=nullptr,bool no_dex=false){return Input{&file,0,file.size,digest,no_dex};};
    const auto stored=make_apk({dexes.begin(),dexes.begin()+4}),packed=make_apk({dexes.begin(),dexes.begin()+4},true),none=make_apk({});
    const TempFile stored_file(stored),packed_file(packed),none_file(none);const std::string wrong(64,'0');
    const auto stored_digest=sha256<std::string>(stored),packed_digest=sha256<std::string>(packed),none_digest=sha256<std::string>(none);
    const auto expected=every_mode({whole(stored_file),whole(packed_file),whole(none_file,nullptr,true)},DMG_OK);
    for(const auto& digest:{stored_digest,packed_digest,none_digest})CHECK(expected.text.find(digest)!=std::string::npos);
    for(unsigned given=1;given<8;++given)CHECK(every_mode({whole(stored_file,given&1?stored_digest.c_str():nullptr),whole(packed_file,given&2?packed_digest.c_str():nullptr),whole(none_file,given&4?none_digest.c_str():nullptr,true)},DMG_OK)==expected);
    Bytes inside(123,0xa5);inside.insert(inside.end(),packed.begin(),packed.end());inside.insert(inside.end(),77,0x5a);const TempFile inside_file(inside);
    CHECK(every_mode({whole(stored_file),{&inside_file,123,packed.size(),nullptr},whole(none_file,nullptr,true)},DMG_OK)==expected);
    // The first bad input decides, whether its digest or its contents are wrong.
    auto damaged=packed;damaged[30+entry_name(0).size()+20]^=0xff;const TempFile bad(damaged);
    every_mode({whole(stored_file,wrong.c_str()),whole(bad)},DMG_SOURCE_MISMATCH);
    every_mode({whole(bad),whole(stored_file,wrong.c_str())},DMG_CORRUPT_INPUT);
    every_mode({whole(stored_file),whole(none_file)},DMG_CORRUPT_INPUT);
}

void concurrent_opens(const std::vector<Bytes>& dexes){
    const auto apk=make_apk(dexes);Engine engine;const auto expected=serial(engine,apk);
    Mode mode(4);std::vector<std::thread> threads;std::atomic<int> wrong{0};
    for(int i=0;i<4;++i)threads.emplace_back([&]{for(int n=0;n<10;++n)if(!(open(engine,apk)==expected))++wrong;});
    for(auto& thread:threads)thread.join();
    CHECK(wrong==0&&engine.idle());
}
// Advances must not show: same smallest budget, errors and kept bytes as exact accounting.
template<class Resource> std::string parse_within(const Bytes& dex,uint64_t limit,int64_t fail_allocation=-1,uint64_t* peak=nullptr,bool* injected=nullptr){
    Account account(limit,0);std::string seen;
    {
        Resource memory(account,MemoryKind::facts);
        test_fail_allocation_after(fail_allocation);
        try{const auto facts=read_metadata(dex,&memory);if constexpr(requires{memory.settle();})memory.settle();seen="kept "+std::to_string(account.total())+" methods "+std::to_string(facts.methods.size());}
        catch(const BudgetExceeded& error){seen=error.what();}
        catch(const std::bad_alloc&){seen="bad_alloc";}
        if(injected)*injected=test_allocations_left<0;
        test_fail_allocation_after(-1);
    }
    CHECK(!account.total()&&!test_live_blocks&&account.peak()<=limit);if(peak)*peak=account.peak();return seen;
}
// The resource as small files and DEX 041 containers use it.
class Unblocked final:public std::pmr::memory_resource {
public:
    Unblocked(Account& account,MemoryKind kind):inner_(account,kind){inner_.without_blocks();}
    void settle(){inner_.settle();}
private:
    CreditResource inner_;
    void* do_allocate(size_t bytes,size_t alignment)override{return inner_.allocate(bytes,alignment);}
    void do_deallocate(void* p,size_t bytes,size_t alignment)override{inner_.deallocate(p,bytes,alignment);}
    bool do_is_equal(const std::pmr::memory_resource& other)const noexcept override{return this==&other;}
};
void advances(const std::vector<Bytes>& dexes,bool limits_only=false){
    for(const auto& dex:dexes){
        uint64_t exact=0,advanced=0;const auto expected=parse_within<AccountResource>(dex,1u<<30,-1,&exact);CHECK(expected.starts_with("kept "));
        test_block_bytes=0;
        CHECK(parse_within<CreditResource>(dex,1u<<30,-1,&advanced)==expected&&advanced>=exact&&advanced<=exact+2*CreditResource::advance);
        // What the blocks hold beyond the accounted bytes: their ends, and small buffers outgrown while parsing.
        CHECK(test_block_bytes&&test_block_bytes<=exact+exact/32+512u*1024u);
        // Without room for whole blocks every small allocation gets its own, at the same budget.
        test_fail_blocks=true;
        for(const uint64_t limit:{uint64_t(1u<<30),exact,exact-1})CHECK(parse_within<CreditResource>(dex,limit)==parse_within<AccountResource>(dex,limit));
        test_fail_blocks=false;
        for(const uint64_t limit:{exact+CreditResource::advance,exact+1,exact,exact-1,exact*3/4,exact/2,exact/10,uint64_t(1)}){
            const auto got=parse_within<CreditResource>(dex,limit);CHECK(got==parse_within<AccountResource>(dex,limit)&&(got==expected)==(limit>=exact));
        }
    }
    if(limits_only)return;  // Failing every allocation in turn is quadratic, so only small files do it.
    int64_t points=0;
    for(bool injected=true;injected;++points){
        CHECK(points<100000);const auto got=parse_within<CreditResource>(dexes[0],1u<<30,points,nullptr,&injected);
        CHECK(got==parse_within<AccountResource>(dexes[0],1u<<30,points)&&(got=="bad_alloc")==injected);
    }
    CHECK(points>3);test_block_bytes=0;
    for(int64_t i=0;i<points;++i){
        bool injected=false;const auto got=parse_within<Unblocked>(dexes[0],1u<<30,i,nullptr,&injected);
        CHECK(got==parse_within<AccountResource>(dexes[0],1u<<30,i)&&(got=="bad_alloc")==injected&&injected==(i+1<points));
    }
    CHECK(!test_block_bytes);
    // A tight budget and a failed system allocation together still leave nothing charged.
    uint64_t exact=0;(void)parse_within<AccountResource>(dexes[0],1u<<30,-1,&exact);
    for(int64_t i=0;i<points;++i)CHECK(parse_within<CreditResource>(dexes[0],exact,i)==parse_within<AccountResource>(dexes[0],exact,i));
    // One allocation larger than an advance, returned in full; refused ones charge nothing.
    {
        Account account(10*CreditResource::advance,0);CreditResource memory(account,MemoryKind::facts);
        const auto size=size_t(5*CreditResource::advance+1);void* block=memory.allocate(size,8);CHECK(account.total()==size);
        void* small=memory.allocate(1,1);CHECK(account.total()==size+CreditResource::advance);
        bool refused=false;try{(void)memory.allocate(size,8);}catch(const BudgetExceeded&){refused=true;}CHECK(refused&&account.total()==size+1);
        memory.deallocate(block,size,8);CHECK(account.total()==1+CreditResource::advance);
        memory.deallocate(small,1,1);memory.settle();CHECK(!account.total()&&!account.category(MemoryKind::facts));
    }
    // Small allocations are aligned, never overlap and are charged as requested, across blocks and beside large ones.
    for(const bool blocks:{true,false}){
        Account account(1u<<30,0);struct Piece {unsigned char* at;size_t size,alignment;unsigned char mark;};std::vector<Piece> pieces;uint64_t owned=0;test_block_bytes=0;
        {
            CreditResource memory(account,MemoryKind::facts);if(!blocks)memory.without_blocks();
            const auto intact=[](const Piece& piece){return std::all_of(piece.at,piece.at+piece.size,[&](unsigned char c){return c==piece.mark;});};
            const auto drop=[&](size_t i){const auto piece=pieces[i];CHECK(intact(piece));memory.deallocate(piece.at,piece.size,piece.alignment);owned-=piece.size;pieces.erase(pieces.begin()+static_cast<std::ptrdiff_t>(i));};
            for(size_t i=0;i<3000;++i){
                const size_t size=i%7?1+i*37%200:CreditResource::small_bytes-3+i%5,alignment=size_t(1)<<(i%6);
                auto* at=static_cast<unsigned char*>(memory.allocate(size,alignment));CHECK(reinterpret_cast<uintptr_t>(at)%alignment==0);
                const auto mark=static_cast<unsigned char>(i*31+7);std::fill_n(at,size,mark);pieces.push_back({at,size,alignment,mark});owned+=size;
                if(i%5==4)drop(i*13%pieces.size());
            }
            for(const auto& piece:pieces)CHECK(intact(piece));
            memory.settle();CHECK(account.total()==owned&&(test_block_bytes>2*CreditResource::block_bytes)==blocks&&(blocks||!test_block_bytes));
            while(!pieces.empty())drop(pieces.size()-1);
            memory.settle();CHECK(!account.total());
        }
        CHECK(!account.total());
    }
    // Without blocks an empty request does not start one either.
    {
        Account account(1u<<30,0);CreditResource memory(account,MemoryKind::facts);memory.without_blocks();test_block_bytes=0;
        void* at=memory.allocate(0,1);CHECK(!test_block_bytes);memory.deallocate(at,0,1);memory.settle();CHECK(!account.total());
    }
    // A block can be filled to its last byte and one byte more starts the next, also after a late without_blocks().
    for(const size_t last:{size_t(1),size_t(2)}){
        Account account(1u<<30,0);CreditResource memory(account,MemoryKind::facts);std::vector<std::pair<void*,size_t>> pieces;test_block_bytes=0;
        const auto add=[&](size_t size){auto* at=memory.allocate(size,1);std::fill_n(static_cast<unsigned char*>(at),size,static_cast<unsigned char>(1));pieces.emplace_back(at,size);memory.without_blocks();};
        for(size_t left=CreditResource::block_bytes-2*sizeof(void*)-(last-1);left;){const auto size=std::min(left,size_t(CreditResource::small_bytes));if(pieces.empty()){auto* at=memory.allocate(size,1);pieces.emplace_back(at,size);}else add(size);left-=size;}
        CHECK(test_block_bytes==CreditResource::block_bytes);add(last);CHECK(test_block_bytes==2*CreditResource::block_bytes);
        for(const auto& [at,size]:pieces)memory.deallocate(at,size,1);
        memory.settle();CHECK(!account.total());
    }
    // Parsed on one thread, released on another, all charging one account.
    {
        Account account(1u<<30,0);struct Parsed {CreditResource memory;std::optional<Facts> facts;explicit Parsed(Account& a):memory(a,MemoryKind::facts){}};
        std::vector<std::unique_ptr<Parsed>> all;for(size_t i=0;i<dexes.size();++i)all.push_back(std::make_unique<Parsed>(account));
        uint64_t kept=0;for(const auto& dex:dexes){Account own(1u<<30,0);AccountResource memory(own,MemoryKind::facts);const auto facts=read_metadata(dex,&memory);kept+=own.total();}
        {std::vector<std::thread> threads;for(size_t t=0;t<4;++t)threads.emplace_back([&,t]{for(size_t i=t;i<all.size();i+=4){all[i]->facts.emplace(read_metadata(dexes[i],&all[i]->memory));all[i]->memory.settle();}});for(auto& thread:threads)thread.join();}
        CHECK(account.total()==kept);
        {std::vector<std::thread> threads;for(size_t t=0;t<4;++t)threads.emplace_back([&,t]{for(size_t i=(t+1)%4;i<all.size();i+=4)all[i].reset();});for(auto& thread:threads)thread.join();}
        CHECK(!account.total()&&!account.category(MemoryKind::facts));
    }
    // The open entry gives unused credit back: an open snapshot owns exactly its facts.
    {
        Engine engine;const auto apk=make_apk(dexes);uint64_t kept=0;
        for(const auto& dex:dexes){Account own(1u<<30,0);AccountResource memory(own,MemoryKind::facts);const auto facts=read_metadata(dex,&memory);kept+=own.total();}
        dmg_source_spec input{sizeof(dmg_source_spec),DMG_ABI_VERSION,DMG_INPUT_APK,0,apk.data(),apk.size(),"base","base",nullptr};
        dmg_source_set_options options{sizeof(dmg_source_set_options),DMG_ABI_VERSION,"parallel",1,64,64u<<20};
        // A snapshot without DEX shows what its own empty indexes take.
        const auto none=make_apk({});auto bare=input;bare.allow_no_dex=1;bare.data=none.data();bare.size=none.size();uint64_t own=0;
        {dmg_snapshot* snapshot=nullptr;dmg_error error{};CHECK(dmg_snapshot_open_sources(engine.p,&bare,1,&options,&snapshot,&error)==DMG_OK);own=engine.stats().fact_bytes;dmg_snapshot_release(snapshot);CHECK(own<1024&&engine.idle());}
        for(size_t workers:{size_t(1),size_t(4)}){
            Mode mode(workers);dmg_snapshot* snapshot=nullptr;dmg_error error{};CHECK(dmg_snapshot_open_sources(engine.p,&input,1,&options,&snapshot,&error)==DMG_OK);
            CHECK(engine.stats().fact_bytes==kept+own);dmg_snapshot_release(snapshot);CHECK(engine.idle());
        }
    }
}
void note_result(std::string& out,dmg_result* result){
    const auto add=[&](uint64_t value){out+=std::to_string(value);out+=',';};
    const auto text=[&](const uint16_t* data,uint64_t size){add(size);for(uint64_t i=0;i<size;++i)add(data[i]);};
    dmg_result_info info{};dmg_query_profile p{};CHECK(dmg_result_get_info(result,&info)==DMG_OK&&dmg_result_get_profile(result,&p)==DMG_OK);
    out+="\nrule ";
    for(const uint64_t value:{uint64_t(info.execution_status),uint64_t(info.coverage),uint64_t(info.decision),uint64_t(info.reason),uint64_t(info.candidates_count),uint64_t(info.visited_methods),uint64_t(info.total_methods)})add(value);
    for(const uint64_t value:{p.work_units,p.fact_requests,p.methods_decoded,p.code_units,p.string_pool_lookups,p.invoke_sites,p.field_uses,p.declared_fields,p.matches_seen,p.sort_comparisons,uint64_t(p.scope_source_count),uint64_t(p.scope_complete),uint64_t(p.order_verified)})add(value);
    for(uint32_t row=0;row<info.candidates_count;++row){
        dmg_method_row method{};dmg_source_info origin{};uint32_t witnesses=0;
        CHECK(dmg_result_get_method(result,row,&method)==DMG_OK&&dmg_result_get_origin(result,row,&origin)==DMG_OK&&dmg_result_get_witness_count(result,row,&witnesses)==DMG_OK);
        out+="\n row ";add(origin.source_index);out+=origin.dex.occurrence_id;add(method.method_index);add(method.code_offset);
        text(method.owner,method.owner_length);text(method.name,method.name_length);text(method.prototype,method.prototype_length);
        for(uint32_t i=0;i<witnesses;++i){dmg_witness w{};CHECK(dmg_result_get_witness(result,row,i,&w)==DMG_OK);
            for(const auto value:{w.kind,w.node_id,w.matched,w.dex_pc,w.opcode,w.reference_index,w.reference_kind,w.extra_proto,w.code_units})add(value);}
    }
    dmg_result_release(result);
}
std::string run_alone(dmg_snapshot* snapshot,dmg_query* query){
    dmg_result* result=nullptr;dmg_error error{};const auto status=dmg_query_execute(snapshot,query,&result,&error);
    if(status!=DMG_OK){CHECK(!result);return "error "+std::to_string(status)+" rule 0 "+error.message;}
    std::string out;note_result(out,result);return out;
}
// A fused batch scans the DEX entries on several threads. Rows, witnesses, counters and
// limits must match the one-thread scan and separate scalar runs, however many threads start.
std::string run_batch(dmg_snapshot* snapshot,const std::vector<dmg_query*>& queries,uint32_t flags){
    dmg_multi_options_v1 options{sizeof(options),DMG_ABI_VERSION,1u<<20,1000000,flags,0};
    dmg_multi_batch_v1* batch=nullptr;uint32_t failed=0;dmg_error error{};std::string out;
    const auto status=dmg_multi_execute_v1(snapshot,queries.data(),uint32_t(queries.size()),&options,&batch,&failed,&error);
    // One rule over its limit fails the whole batch and names that rule.
    if(status!=DMG_OK){CHECK(!batch);return "error "+std::to_string(status)+" rule "+std::to_string(failed)+" "+error.message;}
    for(uint32_t rule=0;rule<queries.size();++rule){
        dmg_result* result=nullptr;CHECK(dmg_multi_batch_get_result_v1(batch,rule,&result)==DMG_OK);note_result(out,result);
    }
    dmg_multi_batch_release_v1(batch);return out;
}
void fused_queries(const std::vector<Bytes>& dexes){
    Engine engine;const auto apk=make_apk(dexes);
    dmg_source_spec input{sizeof(dmg_source_spec),DMG_ABI_VERSION,DMG_INPUT_APK,0,apk.data(),apk.size(),"base","base",nullptr};
    dmg_source_set_options options{sizeof(dmg_source_set_options),DMG_ABI_VERSION,"parallel",1,64,64u<<20};
    dmg_snapshot* snapshot=nullptr;dmg_error error{};CHECK(dmg_snapshot_open_sources(engine.p,&input,1,&options,&snapshot,&error)==DMG_OK);
    const std::string where[]={"true",R"({"name":"uses","using_strings":{"all":["used-string"]}})",R"({"using_strings":{"any":[{"op":"contains","value":"string"}]}})",R"({"invokes":{"all":[{"name":"sink"}]}})"};
    const std::string limits[]={"",R"(,"max_results":1)",R"(,"max_results":3)",R"(,"max_work":1)",R"(,"max_work":200)",R"(,"max_work":2000)"};
    size_t rows=0,errors=0;
    for(const auto& limit:limits){
        std::vector<dmg_query*> queries;
        for(const auto& condition:where){
            const auto json=R"({"schema_version":1,"relation":"method_defs","where":)"+condition+limit+"}";dmg_query* query=nullptr;
            const auto status=dmg_query_compile_json(engine.p,reinterpret_cast<const uint8_t*>(json.data()),json.size(),&query,&error);
            if(status!=DMG_OK)std::fprintf(stderr,"%s: %s\n",json.c_str(),error.message);
            CHECK(status==DMG_OK);queries.push_back(query);
        }
        std::string expected;{Mode mode(1);expected=run_batch(snapshot,queries,DMG_MULTI_FUSE_METHOD_ENUM_V1);CHECK(expected==run_batch(snapshot,queries,0));}
        // One query alone takes the fused path too; an unfused batch of one is the scalar run.
        for(auto* query:queries){
            const auto alone=run_batch(snapshot,{query},0);
            // A batch names its failed rule in its own words, so only the status is compared here.
            const auto same=[&]{const auto got=run_alone(snapshot,query);return alone.starts_with("error ")?got.starts_with(alone.substr(0,alone.find(" rule"))):got==alone;};
            {Mode mode(1);CHECK(same());}
            for(size_t threads:{size_t(0),size_t(1),SIZE_MAX}){Mode mode(4,threads);CHECK(same());}
        }
        rows+=expected.find("\n row ")!=std::string::npos;errors+=expected.starts_with("error ");
        for(int repeat=0;repeat<10;++repeat)for(size_t threads:{size_t(0),size_t(1),size_t(2),SIZE_MAX}){
            Mode mode(4,threads);CHECK(run_batch(snapshot,queries,DMG_MULTI_FUSE_METHOD_ENUM_V1)==expected);
        }
        {
            Mode mode(4);std::atomic<int> different{0};std::vector<std::thread> callers;
            for(int i=0;i<4;++i)callers.emplace_back([&]{for(int repeat=0;repeat<5;++repeat)if(run_batch(snapshot,queries,DMG_MULTI_FUSE_METHOD_ENUM_V1)!=expected)++different;});
            for(auto& caller:callers)caller.join();
            CHECK(!different);
        }
        for(auto* query:queries)dmg_query_release(query);
    }
    CHECK(rows&&errors);std::printf("fused batches with rows=%zu with errors=%zu\n",rows,errors);
    dmg_snapshot_release(snapshot);CHECK(engine.idle());
}
// The limit an engine is given bounds the threads of opening and of fused queries, never their outcome.
void thread_limit(const std::vector<Bytes>& dexes){
    CHECK(dmg_engine_set_max_threads_v1(nullptr,1)==DMG_INVALID_ARGUMENT);
    Engine engine;for(const uint32_t bad:{5u,UINT32_MAX})CHECK(dmg_engine_set_max_threads_v1(engine.p,bad)==DMG_INVALID_ARGUMENT);
    const auto apk=make_apk(dexes);const TempFile file(apk);const auto expected=serial(engine,apk);CHECK(expected.status==DMG_OK);
    dmg_source_spec input{sizeof(dmg_source_spec),DMG_ABI_VERSION,DMG_INPUT_APK,0,apk.data(),apk.size(),"base","base",nullptr};
    dmg_source_set_options options{sizeof(dmg_source_set_options),DMG_ABI_VERSION,"parallel",1,64,64u<<20};
    dmg_snapshot* snapshot=nullptr;dmg_error error{};CHECK(dmg_snapshot_open_sources(engine.p,&input,1,&options,&snapshot,&error)==DMG_OK);
    const std::string json=R"({"schema_version":1,"relation":"method_defs","where":{"using_strings":{"any":[{"op":"contains","value":"string"}]}}})";
    dmg_query* query=nullptr;CHECK(dmg_query_compile_json(engine.p,reinterpret_cast<const uint8_t*>(json.data()),json.size(),&query,&error)==DMG_OK);
    const auto rows=run_batch(snapshot,{query,query},DMG_MULTI_FUSE_METHOD_ENUM_V1);
    // Mode(4) stands for a machine with four processors.
    Mode mode(4);
    for(const uint32_t limit:{1u,2u,3u,4u,0u}){
        CHECK(dmg_engine_set_max_threads_v1(engine.p,limit)==DMG_OK);const size_t extra=(limit?limit:4)-1;
        test_prepare_threads_started=0;CHECK(matches(open(engine,apk),expected));CHECK(test_prepare_threads_started==2*extra);
        test_prepare_threads_started=0;CHECK(matches(open_fds(engine,{&file}),expected));CHECK(test_prepare_threads_started==2*extra);
        test_prepare_threads_started=0;CHECK(run_batch(snapshot,{query,query},DMG_MULTI_FUSE_METHOD_ENUM_V1)==rows);CHECK(test_prepare_threads_started==extra);
        test_prepare_threads_started=0;dmg_result* result=nullptr;CHECK(dmg_query_execute(snapshot,query,&result,&error)==DMG_OK);CHECK(test_prepare_threads_started==extra);dmg_result_release(result);
    }
    dmg_query_release(query);dmg_snapshot_release(snapshot);CHECK(engine.idle());
}
// Every internal field of one query run, or its error with the counters reached.
template<class... T> void note(std::string& s,T... values){((s+=std::to_string(static_cast<uint64_t>(values)),s+=','),...);}
void note_key(std::string& s,const reference::EntityKey& k){note(s,k.source_index,k.ordinal,k.relation,k.dex_pc);}
void note_binding(std::string& s,const reference::Binding& b){note(s,b.label,b.path_length);note_key(s,b.entity);for(uint32_t i=0;i<b.path_length;++i)note(s,b.path[i]);}
std::string describe(const reference::Progress& p){
    std::string s;const auto& f=p.profile;
    note(s,p.visited,p.total,p.scope_source_count,p.scope_complete,p.order_verified,p.scope_derived_unknown,f.work_units,f.fact_requests,f.methods_decoded,f.code_units,
        f.string_pool_lookups,f.invoke_sites,f.field_uses,f.declared_fields,f.matches_seen,f.sort_comparisons,f.unknown_rows,p.graph.has_value());
    if(p.graph){const auto& g=*p.graph;note(s,g.identity_count,g.root_node,g.entity_total,g.entity_visited,g.method_total,g.method_visited,g.events_collected);
        for(const auto& n:g.nodes){s+=" node ";note(s,n.node,n.op,n.input_rows,n.output_rows,n.unknown_rows,n.visited_rows,n.total_rows,n.scan_domain,n.attempted_methods,n.no_body_methods,n.decoded_methods,n.emitted_events,n.code_units,n.complete);}}
    return s;
}
std::string describe(const reference::Result& r){
    std::string s="\nresult ";note(s,r.rows.size(),r.result_limit,r.unique_one_limit_pending);for(const auto i:r.scope_sources)note(s,i);
    for(const auto& c:r.rows){s+="\n row ";note_key(s,c.key());note(s,c.uncertain);
        for(const auto& b:c.bindings){s+=" b ";note_binding(s,b);}
        for(const auto& l:c.links){s+=" l ";note(s,l.node,l.key);note_key(s,l.left);note_key(s,l.right);}
        for(const auto& b:c.proof_bindings){s+=" p ";note(s,b.node);note_binding(s,b.binding);}
        for(const auto& w:c.witnesses){s+=" w ";note(s,w.kind,w.node,w.matched,w.dex_pc,w.opcode,w.reference_index,w.reference_kind,w.extra_proto,w.code_units,w.relation_node,w.source_index,w.entity_ordinal,w.entity_relation,w.entity_pc);}}
    return s;
}
struct Ran {std::string text;uint64_t work=0;size_t rows=0;bool failed=false,cancelled=false,exhausted=false;};
size_t fused_alone=0;
Ran run_one(const reference::DatasetView& data,const query::Plan& plan,size_t workers,uint64_t owned=1u<<30,reference::Cancel cancel={},bool fused=false){
    Ran out;Account account(owned,0);AccountResource memory(account,MemoryKind::scratch);
    {
        reference::Progress progress;std::string end;
        const auto execute=[&]{
            if(fused){
                reference::Result alone(&memory);reference::FusedMethodLane lane{&plan,&progress,&alone,&memory,{}};
                if(reference::execute_fused_methods(data,{&lane,1},nullptr,workers)){++fused_alone;if(lane.error)std::rethrow_exception(lane.error);return alone;}
            }
            return reference::execute(data,plan,progress,&memory,cancel,{},nullptr,workers);
        };
        try{const auto result=execute();end=describe(result);out.rows=result.rows.size();}
        catch(const query::Error& e){out.failed=true;out.cancelled=e.code==query::ErrorCode::cancelled;end="\nquery "+std::to_string(int(e.code))+' '+e.what();}
        catch(const instructions::DecodeError& e){out.failed=true;out.cancelled=e.code==instructions::DecodeCode::cancelled;end="\ndecode "+std::to_string(int(e.code))+' '+std::to_string(e.dex_offset)+' '+std::to_string(e.dex_pc)+' '+e.what();}
        catch(const std::bad_alloc& e){out.failed=out.exhausted=true;end=std::string("\nmemory ")+e.what();}
        out.text=describe(progress)+end;out.work=progress.profile.work_units;
    }
    CHECK(!account.total());return out;
}
void same_run(const Ran& got,const Ran& expected,const std::string& what){
    if(got.text==expected.text)return;
    std::fprintf(stderr,"%s\ngot %.900s\nexpected %.900s\n",what.c_str(),got.text.c_str(),expected.text.c_str());CHECK(!"parallel run differs");
}
// One query scans its sources on several threads. Rows, witnesses, counters, limits and
// errors must match the one-thread scan, however many threads start.
void single_queries(const std::vector<Bytes>& dexes){
    auto damaged=dexes;auto* plain=std::pmr::new_delete_resource();size_t broken=0;
    // An undefined opcode in the first body of two later sources.
    for(const size_t at:{size_t(6),size_t(11)}){
        const auto facts=read_metadata(damaged.at(at),plain);
        for(const auto& method:facts.methods)if(method.code_offset){damaged[at].at(size_t(method.code_offset)+16)=0x3e;++broken;break;}
    }
    CHECK(broken==2);
    const std::string scan=R"({"op":"scan","relation":")";
    const std::string methods=scan+R"(method_defs"})",classes=scan+R"(class_defs"})",fields=scan+R"(field_defs"})";
    const std::string uses=scan+R"(method_defs","where":{"name":"uses"}})",strings=scan+R"(method_defs","where":{"using_strings":{"any":[{"op":"contains","value":"string"}]}}})";
    const std::string second=scan+R"(method_defs","scope":{"slots":["split"]}})";
    const std::string relations[]={R"("method_defs","where":{"using_strings":{"any":[{"op":"contains","value":"string"}]}})",R"("method_defs","where":{"name":"uses"})",R"("class_defs")",R"("field_defs")",
        methods,strings,classes,second,R"({"op":"label","input":)"+uses+R"(,"label":"role"})",R"({"op":"union","inputs":[)"+uses+','+strings+R"(],"semantics":"set","identity":"entity"})",
        R"({"op":"filter","input":)"+methods+R"(,"where":{"name":"uses"}})",R"({"op":"group_by_owner","inputs":[)"+methods+','+fields+R"(]})",
        // Rows rejected by their kind, flags, prototype or field type before the ordinary evaluator.
        R"("method_defs","where":{"all":[{"kind":"normal"},{"flags_contains":8},{"return_type":"V"},{"param_count":0}]})",
        R"("method_defs","where":{"all":[{"not":{"flags_contains":8}},{"all":[{"kind":"normal"},{"owner":{"op":"prefix","value":"L"}}]},{"return_type":"V"}]})",
        R"("method_defs","where":{"all":[{"flags":{"domain":"reflection","mode":"contains","value":8}},{"all":[{"kind":"normal"},{"return_type":"V"}]}]},"required_capabilities":["reflection_flags_static"])",
        R"("method_defs","where":{"flags":{"domain":"reflection","mode":"contains","value":32}},"required_capabilities":["reflection_flags_static"])",
        R"("method_defs","where":{"not":{"flags":{"domain":"reflection","mode":"contains","value":8}}},"required_capabilities":["reflection_flags_static"])",
        R"("field_defs","where":{"all":[{"not":{"flags":{"domain":"reflection","mode":"contains","value":8}}},{"type":"I"}]},"required_capabilities":["reflection_flags_static"])",
        R"("field_defs","where":{"type":"I"})",R"("field_defs","where":{"all":[{"name":"shared"},{"flags_contains":8},{"type":"J"},{"owner":{"op":"prefix","value":"Lcatalog/"}}]})",
        scan+R"(field_defs","where":{"any":[{"type":"J"},{"type":"I"}]}})",scan+R"(field_defs","where":{"all":[{"flags_exact":1},{"type":"I"},{"owner":"Lcatalog/Base;"}]}})",
        scan+R"(method_defs","where":{"all":[{"kind":"normal"},{"flags_contains":8},{"using_strings":{"any":[{"op":"contains","value":"string"}]}}]}})",
        R"({"op":"group_by_owner","inputs":[)"+scan+R"(field_defs","where":{"type":"I"}},)"+scan+R"(method_defs","where":{"all":[{"kind":"normal"},{"prototype":"()V"}]}}]})"};
    size_t compared=0,rows=0,limited=0,corrupt=0,started=0;
    for(const auto* files:{&dexes,&std::as_const(damaged)}){
        std::vector<Facts> facts;facts.reserve(files->size());for(const auto& file:*files)facts.push_back(read_metadata(file,plain));
        // Flags whose reflection value is unknown or differs from the stored bits.
        for(auto& file:facts){
            if(!file.methods.empty()){file.methods.front().access_flags|=0x20000;file.methods.back().access_flags|=0x20;}
            if(!file.field_definitions.empty())file.field_definitions.back().access_flags|=0x20;
        }
        std::vector<reference::SourceView> sources;for(uint32_t i=0;i<files->size();++i)sources.push_back({i,i%2,&facts[i],(*files)[i]});
        const std::string_view slots[]={"base","split"};
        for(const bool complete:{true,false})for(const auto& relation:relations){
            const reference::DatasetView data{sources,slots,complete};const auto json=R"({"schema_version":1,"relation":)"+relation+'}';
            auto plan=[&]{try{return query::compile(json,plain,plain);}catch(const std::exception& e){std::fprintf(stderr,"%s: %s\n",json.c_str(),e.what());throw;}}();
            const auto check=[&](const std::string& what){
                const auto expected=run_one(data,plan,1);same_run(run_one(data,plan,4),expected,json+' '+what);
                for(const size_t workers:{size_t(1),size_t(4)})same_run(run_one(data,plan,workers,1u<<30,{},true),expected,json+" fused "+what);++compared;limited+=expected.failed;return expected;
            };
            const auto full=check("full");rows+=full.rows;corrupt+=full.failed;test_prepare_threads_started=0;
            for(int repeat=0;repeat<5;++repeat)for(const size_t workers:{size_t(2),size_t(4)})for(const size_t threads:{size_t(0),size_t(1),SIZE_MAX}){
                Mode mode(0,threads);same_run(run_one(data,plan,workers),full,json);++compared;
            }
            started+=test_prepare_threads_started;
            const auto work=plan.max_work;const auto step=std::max<uint64_t>(1,full.work/60);
            for(uint64_t left=0;left<=full.work+step;left+=step){plan.max_work=std::max<uint64_t>(1,left);check("max_work "+std::to_string(plan.max_work));}
            for(const auto left:{full.work-1,full.work,full.work+1}){plan.max_work=left;check("max_work "+std::to_string(left));}
            plan.max_work=work;
            const auto results=plan.max_results;for(const size_t n:{size_t(1),size_t(3),full.rows-1,full.rows,full.rows+1})if(n&&n<=results){plan.max_results=uint32_t(n);check("max_results "+std::to_string(n));}plan.max_results=results;
            const auto middle=plan.max_intermediate_rows;for(const uint32_t n:{1u,2u,5u,20u,60u}){plan.max_intermediate_rows=n;check("max_intermediate_rows "+std::to_string(n));}plan.max_intermediate_rows=middle;
            const bool alone=[&]{const auto before=fused_alone;run_one(data,plan,1,1u<<30,{},true);return fused_alone!=before;}();
            // Too little memory for several threads must still leave the one-thread result.
            for(uint64_t owned=256;owned<(uint64_t(1)<<22);owned+=owned/3){
                const auto one=run_one(data,plan,1,owned),many=run_one(data,plan,4,owned);
                // The text of a memory error names the bytes owned at that moment, which may differ.
                if(many.text!=full.text)CHECK(one.exhausted&&many.exhausted);
                if(alone){const auto lone=run_one(data,plan,1,owned,{},true),shared=run_one(data,plan,4,owned,{},true);if(shared.text!=full.text)CHECK(lone.exhausted&&shared.exhausted);}
            }
            for(const bool fused:{false,true})if(alone||!fused)for(int64_t n=0;n<200;++n){
                test_fail_allocation_after(n);const auto many=run_one(data,plan,4,1u<<30,{},fused);const bool injected=test_allocations_left<0;test_fail_allocation_after(-1);
                CHECK(many.failed||many.text==full.text);if(!injected)break;
            }
            for(const int checks:{0,1,5,50,500}){
                std::atomic<int> left{checks};const auto many=run_one(data,plan,4,1u<<30,{[](void* p)noexcept{return static_cast<std::atomic<int>*>(p)->fetch_sub(1)<=0;},&left});
                CHECK(many.cancelled||many.text==full.text);
            }
        }
    }
    CHECK(rows&&limited&&corrupt&&started&&fused_alone);std::printf("single queries compared=%zu rows=%zu limited=%zu corrupt=%zu threads=%zu\n",compared,rows,limited,corrupt,started);
}
// Conditions decided without the ordinary evaluator, alone and combined, on rows with several
// prototypes per owner, unknown flags and owners without a class definition. The one-thread
// scan always takes the ordinary path.
void row_conditions(const std::vector<Bytes>& dexes,const Bytes& shared){
    auto* plain=std::pmr::new_delete_resource();const std::vector<const Bytes*> files{&dexes.at(1),&dexes.at(3),&shared,&shared,&dexes.at(3)};
    std::vector<Facts> facts;facts.reserve(files.size());for(const auto* file:files)facts.push_back(read_metadata(*file,plain));
    auto& methods=facts[3];methods.methods.front().access_flags|=0x20;methods.field_definitions.front().access_flags|=0x100;
    methods.class_definition_by_type.at(methods.method_refs[methods.methods.back().method_index].owner)=UINT32_MAX;
    auto& fields=facts[4];fields.class_definition_by_type.at(fields.field_refs[fields.field_definitions.back().field_ref_index].owner)=UINT32_MAX;
    std::vector<reference::SourceView> sources;for(uint32_t i=0;i<files.size();++i)sources.push_back({i,i%2,&facts[i],*files[i]});
    const std::string_view slots[]={"base","split"};const reference::DatasetView data{sources,slots,true};
    const auto reflection=[](const char* key,const char* mode,int value){return std::string("{\"")+key+R"(":{"domain":"reflection","mode":")"+mode+R"(","value":)"+std::to_string(value)+"}}";};
    const auto unknown=reflection("flags","contains",1024);
    struct Case {const char* relation;std::string where;};
    std::vector<Case> cases;
    for(const char* where:{
        // The owner decides nothing about the prototype, and a rejected owner ends the row.
        R"({"all":[{"owner":{"op":"prefix","value":"Lsample/"}},{"param_count":1}]})",R"({"all":[{"owner":{"op":"prefix","value":"Labsent/"}},{"return_type":"J"}]})",
        R"({"all":[{"owner":"Lsample/Base;"},{"prototype":{"op":"contains","value":"I)V"}}]})",R"({"all":[{"parameter":{"index":0,"type":"J"}},{"parameter":{"index":1,"type":"I"}}]})",
        R"({"all":[{"name":{"op":"exact","value":"GAMMA","ascii_case_insensitive":true}},{"param_count":{"min":0,"max":1}}]})",
        R"({"superclass":"Lsample/Base;"})",R"({"not":{"superclass":"Ljava/lang/Object;"}})",R"({"all":[{"flags_contains":8},{"superclass":"Lsample/Base;"}]})",
        R"({"direct_interface":"Lsample/Marker;"})",R"({"not":{"direct_interface":"Labsent;"}})",R"({"any":[{"superclass":"Labsent;"},{"name":"absent"}]})",
        // A group with a body condition comes after all metadata conditions.
        R"({"all":[{"all":[{"name":"uses"},{"using_strings":{"any":[{"op":"contains","value":"string"}]}}]},{"flags_contains":8}]})"})cases.push_back({"method_defs",where});
    for(const char* where:{R"({"all":[{"owner":{"op":"prefix","value":"Lcatalog/"}},{"type":"I"}]})",R"({"all":[{"owner":{"op":"prefix","value":"Labsent/"}},{"type":"Z"}]})",
        R"({"superclass":"Lcatalog/Base;"})",R"({"direct_interface":"Lcatalog/InterfaceA;"})",R"({"any":[{"direct_interface":"Labsent;"},{"name":"absent"}]})"})cases.push_back({"field_defs",where});
    for(const char* relation:{"method_defs","field_defs"}){
        for(const char* mode:{"contains","exact","any"})for(const int value:{1,1024,1025})
            cases.push_back({relation,std::string(R"({"owner_flags":{"domain":"dex","mode":")")+mode+R"(","value":)"+std::to_string(value)+"}}"});
        for(const auto& where:{unknown,"{\"not\":"+unknown+'}',"{\"any\":["+unknown+R"(,{"name":"absent"}]})","{\"all\":["+unknown+R"(,{"name":{"op":"prefix","value":""}}]})",
            "{\"not\":{\"all\":["+unknown+R"(,{"name":{"op":"prefix","value":"a"}}]}})",reflection("flags","exact",9),reflection("flags","any",2),reflection("owner_flags","contains",1)})cases.push_back({relation,where});
    }
    size_t compared=0,rows=0;
    for(const auto& item:cases)for(const bool graph:{false,true}){
        const bool projected=item.where.find("\"reflection\"")!=std::string::npos;
        const auto condition=std::string("\"")+item.relation+R"(","where":)"+item.where;
        const auto json=R"({"schema_version":1,"relation":)"+(graph?R"({"op":"scan","relation":)"+condition+'}':condition)+
            (!projected?"":graph?R"(,"required_capabilities":["reflection_flags_static","reflection_relational"])":R"(,"required_capabilities":["reflection_flags_static"])")+'}';
        auto plan=[&]{try{return query::compile(json,plain,plain);}catch(const std::exception& e){std::fprintf(stderr,"%s: %s\n",json.c_str(),e.what());throw;}}();
        const auto check=[&](uint64_t limit){
            plan.max_work=limit;const auto what=json+" max_work "+std::to_string(limit);const auto expected=run_one(data,plan,1);
            same_run(run_one(data,plan,4),expected,what);for(const size_t workers:{size_t(1),size_t(4)})same_run(run_one(data,plan,workers,1u<<30,{},true),expected,what+" fused");
            ++compared;return expected;
        };
        const auto full=check(plan.max_work);CHECK(!full.failed);rows+=full.rows;const auto step=std::max<uint64_t>(1,full.work/80);
        for(uint64_t limit=1;limit<full.work;limit+=step)check(limit);
        for(const auto limit:{full.work-1,full.work,full.work+1})check(limit);
    }
    CHECK(rows);std::printf("row conditions cases=%zu compared=%zu rows=%zu\n",cases.size(),compared,rows);
}
// The outcomes kept per prototype for rules decided one by one share one limit per source,
// however many rules a batch has.
void row_table_limit(const Bytes& file){
    constexpr size_t limit=size_t{4}<<20,prototypes=300000,rules=16;auto* plain=std::pmr::new_delete_resource();
    std::vector<Facts> facts;facts.reserve(2);std::vector<reference::SourceView> sources;
    for(uint32_t i=0;i<2;++i){facts.push_back(read_metadata(file,plain));const auto first=facts[i].prototypes.at(0);facts[i].prototypes.resize(prototypes,first);sources.push_back({i,0,&facts[i],file});}
    const std::string_view slot="base";const reference::DatasetView data{sources,std::span(&slot,1),true};
    const auto plan=query::compile(R"({"schema_version":1,"relation":"method_defs","where":{"all":[{"return_type":"V"},{"flags_contains":8}]}})",plain,plain);
    Account account(uint64_t{1}<<30,0);AccountResource memory(account,MemoryKind::scratch);
    {
        std::vector<reference::Progress> progress(rules);std::vector<reference::Result> results;std::vector<reference::FusedMethodLane> lanes;results.reserve(rules);
        for(size_t i=0;i<rules;++i){results.emplace_back(&memory);lanes.push_back({&plan,&progress[i],&results[i],&memory,{}});}
        CHECK(reference::execute_fused_methods(data,lanes,nullptr,2));for(size_t i=0;i<rules;++i)CHECK(!lanes[i].error&&!results[i].rows.empty()&&results[i].rows.size()==results[0].rows.size());
    }
    std::printf("row tables peak=%llu\n",static_cast<unsigned long long>(account.peak()));
    CHECK(!account.total()&&account.peak()>=prototypes*sizeof(uint32_t)&&account.peak()<=2*limit+(size_t{1}<<20));
}
// Every part of an owner group belongs to that class, also after larger and rejected groups,
// and a small group keeps no more memory than it needs.
void group_members(const std::vector<Bytes>& dexes,const Bytes& shared){
    auto* plain=std::pmr::new_delete_resource();const std::vector<const Bytes*> files{&shared,&dexes.at(1),&shared,&dexes.at(3),&shared};
    std::vector<Facts> facts;facts.reserve(files.size());for(const auto* file:files)facts.push_back(read_metadata(*file,plain));
    {auto& methods=facts[2].methods;const auto last=methods.back();for(int i=0;i<300;++i)methods.push_back(last);}
    std::vector<reference::SourceView> sources;for(uint32_t i=0;i<files.size();++i)sources.push_back({i,0,&facts[i],*files[i]});
    const auto owner=[&](const reference::EntityKey& key){
        const auto& f=facts.at(key.source_index);if(key.relation==query::Relation::class_defs)return key.ordinal;
        CHECK(key.relation==query::Relation::method_defs);return f.class_definition_by_type.at(f.method_refs.at(f.methods.at(key.ordinal).method_index).owner);
    };
    // Flags without a known reflection value: all but one member of the large class, and some members of the last two files.
    {
        const auto of=[&](uint32_t s,uint32_t m){return owner({s,m,query::Relation::method_defs});};
        auto& methods=facts[2].methods;const auto large_class=of(2,uint32_t(methods.size()-1));bool first=true;
        for(uint32_t m=0;m<methods.size();++m)if(of(2,m)==large_class){if(!first)methods[m].access_flags|=0x200;first=false;}
        for(const uint32_t s:{3u,4u})for(size_t m=1;m<facts[s].methods.size();m+=3)facts[s].methods[m].access_flags|=0x200;
    }
    std::vector<std::vector<size_t>> members,readable;
    for(uint32_t s=0;s<facts.size();++s){
        members.emplace_back(facts[s].class_definitions.size());readable.emplace_back(facts[s].class_definitions.size());
        for(uint32_t m=0;m<facts[s].methods.size();++m){
            const auto c=owner({s,m,query::Relation::method_defs});++members[s].at(c);
            readable[s].at(c)+=query::reflection_flags::project(facts[s].methods[m].access_flags,query::reflection_flags::Target::method).has_value();
        }
    }
    const std::string_view slot="base";const std::string sides=R"("on":"local_owner","left":{"op":"scan","relation":"method_defs","where":{"name":{"op":"prefix","value":""}}},"right":{"op":"scan","relation":"class_defs"}})";
    const std::string joined=R"([{"op":"label","label":"joined","input":{"op":"join",)"+sides+R"(},{"op":"label","label":"kept","input":{"op":"semi_join",)"+sides+"}]";
    // The same groups from rows with expand paths, from rows that may or may not match in an incomplete scope, and from
    // both kinds of rows. Groups that may or may not match are only counted: the result never holds them.
    const std::string all=R"({"op":"scan","relation":"method_defs"})";
    const std::string expanded=R"([{"op":"bounded_expand","input":)"+all+R"(,"min_depth":0,"max_depth":0,"max_visited":100000,"max_edges":100000,"max_paths":100000}])";
    const std::string unknown=R"([{"op":"semi_join","on":"same_entity","left":)"+all+R"(,"right":{"op":"scan","relation":"method_defs","where":{"name":"absent"}}}])";
    const std::string partly=R"([{"op":"scan","relation":"method_defs","where":{"flags":{"domain":"reflection","mode":"contains","value":0}}}])";
    struct Range {size_t minimum,maximum;};size_t large=0,small=0,rejected=0,certain=0,doubtful=0,crossed=0;
    for(const auto range:{Range{1,1000},Range{2,1000},Range{1,8},Range{2,8},Range{200,1000}})for(const bool complete:{true,false})for(const size_t workers:{size_t(1),size_t(4)})for(const auto* inputs:{&joined,&expanded,&unknown,&partly}){
        if(inputs==&unknown&&complete)continue;
        const reference::DatasetView data{sources,std::span(&slot,1),complete};
        const auto json=R"({"schema_version":1,"max_results":1000,"relation":{"op":"group_by_owner","inputs":)"+*inputs+R"(,"min":)"+std::to_string(range.minimum)+R"(,"max":)"+std::to_string(range.maximum)+'}'+
            (inputs==&partly?R"(,"required_capabilities":["reflection_flags_static","reflection_relational"])":"")+'}';
        auto plan=[&]{try{return query::compile(json,plain,plain);}catch(const std::exception& e){std::fprintf(stderr,"%s: %s\n",json.c_str(),e.what());throw;}}();
        std::vector<reference::EntityKey> expected;size_t accepted=0;
        for(uint32_t s=0;s<members.size();++s)for(uint32_t c=0;c<members[s].size();++c)if(const auto n=members[s][c]){
            const auto sure=inputs==&unknown?0:inputs==&partly?readable[s][c]:n;
            if(n<range.minimum||sure>range.maximum){++rejected;continue;}
            ++accepted;if(complete&&sure==n)expected.push_back({s,c,query::Relation::class_defs});
            if(complete&&inputs==&partly){certain+=sure==n;doubtful+=sure<n;crossed+=n>range.maximum;}
        }
        Account account(uint64_t{1}<<30,0);AccountResource memory(account,MemoryKind::scratch);
        {
            reference::Progress progress;const auto result=reference::execute(data,plan,progress,&memory,{},{},nullptr,workers);CHECK(progress.graph.has_value());size_t groups=0;
            for(const auto& node:progress.graph->nodes)if(node.op==query::RelOp::group_by_owner){++groups;CHECK(node.output_rows==accepted&&node.unknown_rows==accepted-expected.size());}
            CHECK(groups==1&&result.rows.size()==expected.size());
            for(size_t i=0;i<result.rows.size();++i){
                const auto& row=result.rows[i];const auto key=row.key();CHECK(key==expected[i]&&!row.uncertain);
                const auto own=[&](const reference::EntityKey& part){CHECK(part.source_index==key.source_index&&owner(part)==key.ordinal);};
                const auto count=members.at(key.source_index).at(key.ordinal);std::vector<bool> seen(facts[key.source_index].methods.size());size_t distinct=0;
                for(const auto& b:row.bindings){own(b.entity);if(b.entity.relation==query::Relation::method_defs&&!seen.at(b.entity.ordinal)){seen[b.entity.ordinal]=true;++distinct;}}
                for(const auto& link:row.links){own(link.left);own(link.right);}
                for(const auto& proof:row.proof_bindings)own(proof.binding.entity);
                for(const auto& w:row.witnesses)own({w.source_index,w.entity_ordinal,w.entity_relation});
                CHECK(distinct==count&&row.expand_paths.size()==(inputs==&expanded?count:0));
                for(const auto& path:row.expand_paths){own(path.seed);own(path.endpoint);CHECK(!path.uncertain);}
                if(inputs==&joined)CHECK(row.links.size()==2*count&&!row.proof_bindings.empty()&&row.witnesses.size()>=2*count);
                if(count>256){++large;continue;}
                ++small;CHECK(row.bindings.capacity()==row.bindings.size()&&row.links.capacity()==row.links.size()&&row.proof_bindings.capacity()==row.proof_bindings.size()&&row.witnesses.capacity()==row.witnesses.size());
            }
        }
        CHECK(!account.total());
    }
    CHECK(large&&small&&rejected&&certain&&doubtful&&crossed);
    std::printf("group members large=%zu small=%zu rejected=%zu certain=%zu doubtful=%zu crossed=%zu\n",large,small,rejected,certain,doubtful,crossed);
}
}

// Two logical headers sharing one string area, laid out as by tests/fixtures/dex041/generate.py.
Bytes make_041(){
    Bytes b(448);
    const auto at=[&](size_t offset,std::initializer_list<uint32_t> values,int size=4){Bytes piece;for(const auto value:values)put(piece,value,size);std::copy(piece.begin(),piece.end(),b.begin()+std::ptrdiff_t(offset));};
    size_t id=240;
    for(const std::string text:{"LA;","LB;","V","alpha","beta","hello"}){at(id,{uint32_t(b.size())});id+=4;b.push_back(uint8_t(text.size()));b.insert(b.end(),text.begin(),text.end());b.push_back(0);}
    while(b.size()%4)b.push_back(0);
    uint32_t maps[2];
    for(uint32_t i=0;i<2;++i){
        maps[i]=uint32_t(b.size());
        const uint32_t items[][3]={{0,1,i*120},{1,6,240},{2,2,264+8*i},{3,1,280+12*i},{5,1,304+8*i},{6,1,320+32*i},{0x2001,1,384+24*i},{0x2000,1,432+8*i},{0x2002,6,448},{0x1000,1,maps[i]}};
        put(b,uint32_t(std::size(items)),4);for(const auto& item:items){put(b,item[0],4);put(b,item[1],4);put(b,item[2],4);}
    }
    const auto size=uint32_t(b.size());
    for(uint32_t i=0;i<2;++i){
        at(264+8*i,{i,2});at(280+12*i,{2,1,0});at(304+8*i,{0,0},2);at(308+8*i,{3+i});
        at(320+32*i,{0,1,UINT32_MAX,0,UINT32_MAX,0,432+8*i,0});
        const uint32_t code=384+24*i;at(code,{1,0,0,0},2);at(code+8,{0,3});at(code+16,{0x001a,5,0x000e},2);
        at(432+8*i,{0,0,1,0,0,9,(code&127)|128,code>>7},1);
        const uint32_t h=i*120;at(h,{'d','e','x','\n','0','4','1',0},1);
        at(h+32,{i?size-120:120,120,0x12345678,0,0,maps[i],6,240,2,264+8*i,1,280+12*i,0,0,1,304+8*i,1,320+32*i,0,0,size,h});
    }
    return b;
}

// Each header decodes the whole string area and drops most of it, so this parser must not keep blocks.
void container_041(const std::vector<Bytes>& dexes){
    const auto bytes=make_041();const auto size=uint32_t(bytes.size());
    const dmg_dex041_open_options_v1 options{sizeof(options),DMG_ABI_VERSION,1,1,4,1u<<20,"parallel","base",nullptr};
    const auto open_041=[&](const Engine& engine,int64_t fail_allocation=-1,bool* injected=nullptr){
        dmg_snapshot* snapshot=nullptr;dmg_error error{};test_fail_allocation_after(fail_allocation);
        const auto status=dmg_snapshot_open_dex041_copy_v1(engine.p,bytes.data(),bytes.size(),&options,&snapshot,&error);
        if(injected)*injected=test_allocations_left<0;
        test_fail_allocation_after(-1);
        if(status!=DMG_OK){CHECK(!snapshot);if(fail_allocation<0&&status!=DMG_BUDGET_EXCEEDED)std::fprintf(stderr,"041: %d at %llu %s\n",int(status),static_cast<unsigned long long>(error.offset),error.message);return status;}
        CHECK(snapshot);dmg_snapshot_overview overview{};CHECK(dmg_snapshot_get_overview(snapshot,&overview)==DMG_OK);
        CHECK(overview.source_count==2&&overview.class_count==2&&overview.method_def_count==2&&overview.string_count==12&&overview.input_bytes==size);
        dmg_dex041_source_info_v1 info{};std::string logical;
        for(uint32_t i=0;i<2;++i){
            CHECK(dmg_snapshot_get_dex041_source_info_v1(snapshot,i,&info,sizeof(info))==DMG_OK);
            CHECK(info.source_index==i&&info.header_offset==i*120&&info.logical_file_size==(i?size-120:120)&&info.container_size==size&&info.logical_dex_id!=logical);logical=info.logical_dex_id;
        }
        CHECK(dmg_snapshot_get_dex041_source_info_v1(snapshot,2,&info,sizeof(info))==DMG_INVALID_ARGUMENT);
        dmg_snapshot_release(snapshot);return status;
    };
    Engine engine;test_block_bytes=0;CHECK(open_041(engine)==DMG_OK&&engine.idle()&&!test_block_bytes);
    CHECK(serial(engine,make_apk({dexes.front()})).status==DMG_OK&&test_block_bytes);  // The count does see an ordinary DEX.
    int64_t points=0;
    for(;;++points){
        CHECK(points<100000);bool injected=false;const auto status=open_041(engine,points,&injected);CHECK(engine.idle());
        if(!injected){CHECK(status==DMG_OK);break;}
        CHECK(status==DMG_OUT_OF_MEMORY);
    }
    size_t refused=0;
    for(uint64_t extra=1024;;extra+=1024){
        CHECK(extra<(1u<<20));Engine small(engine.base+extra);const auto status=open_041(small);CHECK(small.idle());
        if(status==DMG_OK)break;
        CHECK(status==DMG_BUDGET_EXCEEDED);++refused;
    }
    CHECK(points>10&&refused);std::printf("041 allocation points=%lld refused budgets=%zu\n",static_cast<long long>(points),refused);
}

// The file grown to size by zeros before its map, which has to come last.
Bytes padded(Bytes dex,size_t size){
    const auto word=[&](size_t at){return uint32_t(dex[at])|uint32_t(dex[at+1])<<8|uint32_t(dex[at+2])<<16|uint32_t(dex[at+3])<<24;};
    const auto set=[&](size_t at,uint32_t value){for(size_t i=0;i<4;++i)dex[at+i]=uint8_t(value>>(8*i));};
    const auto map=word(52),count=word(map),extra=uint32_t(size-dex.size());
    CHECK(size>dex.size()&&extra%4==0&&map+4+size_t{count}*12==dex.size());
    for(size_t i=0;i<count;++i){const auto at=map+4+i*12;if((word(at)&0xffff)==0x1000)set(at+8,map+extra);}
    set(32,uint32_t(size));set(52,map+extra);set(104,word(104)+extra);
    dex.insert(dex.begin()+static_cast<std::ptrdiff_t>(map),extra,uint8_t{0});return dex;
}
void block_minimum(const Bytes& small){
    Engine engine;const auto blocks=[&](const Bytes& dex){test_block_bytes=0;CHECK(serial(engine,make_apk({dex})).status==DMG_OK&&engine.idle());return test_block_bytes!=0;};
    test_prepare_block_minimum=small.size()+1;CHECK(!blocks(small));test_prepare_block_minimum=small.size();CHECK(blocks(small));
    test_prepare_block_minimum=SIZE_MAX;constexpr size_t minimum=size_t{1}<<20;  // The real limit.
    CHECK(!blocks(small)&&!blocks(padded(small,minimum-4))&&blocks(padded(small,minimum)));
    test_prepare_block_minimum=0;
}

int main(int argc,char** argv){
    CHECK(argc>=5);--argc;  // The last file is large enough for parsing to set the memory peak.
    std::vector<Bytes> dexes;for(int i=0;i<12;++i)dexes.push_back(load(argv[1+i%(argc-1)]));
    test_prepare_block_minimum=0;  // The files here are small, but blocks are to be tested too.
    same_result(dexes);first_error(dexes);budget(dexes);budget(std::vector<Bytes>(12,load(argv[argc])));allocation_failures(dexes);descriptors(dexes);descriptor_digest(dexes);descriptor_inputs(dexes);advances(dexes);advances({load(argv[argc])},true);concurrent_opens(dexes);fused_queries(dexes);thread_limit(dexes);
    single_queries(dexes);
    container_041(dexes);
    block_minimum(dexes.front());
    row_table_limit(dexes.at(1));
    group_members(dexes,load((std::filesystem::path(argv[1]).parent_path()/"extended"/"shared-items.dex").string().c_str()));
    row_conditions(dexes,load((std::filesystem::path(argv[1]).parent_path()/"extended"/"shared-items.dex").string().c_str()));
    CHECK(!test_live_blocks);
    std::printf("parallel open OK, idle engine=%llu\n",static_cast<unsigned long long>(Engine().base));
}
