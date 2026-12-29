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
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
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
extern std::atomic<size_t> test_prepare_workers,test_prepare_thread_limit,test_prepare_fault_entry;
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

Bytes stored_apk(const std::vector<Bytes>& dexes){
    Bytes out,directory;
    for(size_t i=0;i<dexes.size();++i){
        const auto name=entry_name(i);const auto& dex=dexes[i];
        const auto crc=crc32(dex),size=uint32_t(dex.size()),at=uint32_t(out.size());
        const auto common=[&](Bytes& to){
            put(to,20,2);put(to,0,2);put(to,0,2);put(to,0,2);put(to,33,2);
            put(to,crc,4);put(to,size,4);put(to,size,4);put(to,uint32_t(name.size()),2);put(to,0,2);
        };
        put(out,0x04034b50,4);common(out);out.insert(out.end(),name.begin(),name.end());out.insert(out.end(),dex.begin(),dex.end());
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
    bool idle()const{const auto s=stats();return s.owned_bytes==base&&!s.source_bytes&&!s.fact_bytes&&!s.scratch_bytes;}
    dmg_engine_stats stats()const{dmg_engine_stats s{};CHECK(dmg_engine_get_stats(p,&s)==DMG_OK);return s;}
};

struct Outcome {
    dmg_status status=DMG_OK;uint64_t offset=0;std::string message,identity;
    bool operator==(const Outcome&)const=default;
};

// identity covers order, entry names, digests, IDs and counts of every source.
Outcome collect(Outcome out,dmg_snapshot* snapshot,const dmg_error& error,size_t per_input=SIZE_MAX){
    if(out.status!=DMG_OK){CHECK(!snapshot);out.offset=error.offset;out.message=error.message;return out;}
    CHECK(snapshot);
    dmg_snapshot_overview overview{};CHECK(dmg_snapshot_get_overview(snapshot,&overview)==DMG_OK);out.identity=overview.snapshot_id;
    dmg_source_info info{};
    for(uint32_t i=0;dmg_snapshot_get_source_info(snapshot,i,&info)==DMG_OK;++i){
        CHECK(info.source_index==i&&info.archive_entry_name==entry_name(i%per_input)&&info.crc_verified==1);
        out.identity+='\n';out.identity+=info.archive_entry_name;
        for(const char* text:{info.dex.source_sha256,info.dex.content_id,info.dex.occurrence_id,info.logical_dex_id}){out.identity+='|';out.identity+=text;}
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
Outcome open_fds(const Engine& engine,const std::vector<const TempFile*>& files,size_t per_input=SIZE_MAX){
    const char* const slots[]={"base","split"};CHECK(files.size()<=2);
    std::vector<dmg_apk_fd_spec_v1> inputs;
    for(size_t i=0;i<files.size();++i)inputs.push_back({sizeof(dmg_apk_fd_spec_v1),DMG_ABI_VERSION,files[i]->file,0,0,files[i]->size,slots[i],slots[i],nullptr});
    dmg_apk_fd_options_v1 options{sizeof(options),DMG_ABI_VERSION,"parallel",1,64,16u<<20,32u<<20,16u<<20,64u<<20,1000,0,1u<<20,1u<<20};
    dmg_snapshot* snapshot=nullptr;dmg_error error{};Outcome out;
    out.status=dmg_snapshot_open_apk_fds_v1(engine.p,inputs.data(),uint32_t(inputs.size()),&options,&snapshot,&error);
    return collect(std::move(out),snapshot,error,per_input);
}

struct Mode {
    explicit Mode(size_t workers,size_t threads=SIZE_MAX,size_t fault=SIZE_MAX,bool over_budget=false){test_prepare_fault_budget=over_budget;test_prepare_workers=workers;test_prepare_thread_limit=threads;test_prepare_fault_entry=fault;}
    ~Mode(){test_prepare_fault_budget=false;test_prepare_workers=0;test_prepare_thread_limit=SIZE_MAX;test_prepare_fault_entry=SIZE_MAX;}
};
Outcome serial(const Engine& engine,const Bytes& apk){Mode mode(1);return open(engine,apk);}

void same_result(const std::vector<Bytes>& dexes){
    Engine engine;
    for(size_t count:{size_t(1),size_t(2),size_t(3),dexes.size()}){
        const auto apk=stored_apk({dexes.begin(),dexes.begin()+std::ptrdiff_t(count)});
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
        const auto apk=stored_apk(broken);const auto expected=serial(engine,apk);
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
    const auto apk=stored_apk(dexes);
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
    const auto apk=stored_apk({dexes.begin(),dexes.begin()+3});Engine engine;const auto expected=serial(engine,apk);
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
    const auto apk=stored_apk(dexes);const TempFile good(apk);
    const auto expected=serial(engine,apk);CHECK(expected.status==DMG_OK);every_mode({&good},expected,SIZE_MAX);
    {Mode mode(4,SIZE_MAX,2);CHECK(open_fds(engine,{&good}).status==DMG_OUT_OF_MEMORY);CHECK(engine.idle());}
    const auto pair=[&]{Mode mode(1);return open_fds(engine,{&good,&good},dexes.size());}();
    CHECK(pair.status==DMG_OK&&size_t(std::count(pair.identity.begin(),pair.identity.end(),'\n'))==2*dexes.size());
    every_mode({&good,&good},pair,dexes.size());

    auto broken=dexes;broken[7][32]^=1;broken[4][0]^=1;
    const auto bad_apk=stored_apk(broken);const TempFile bad(bad_apk);
    const auto error=serial(engine,bad_apk);CHECK(error.status!=DMG_OK&&error.message.starts_with("DEX entry "+entry_name(4)+": "));
    every_mode({&bad},error,SIZE_MAX);every_mode({&good,&bad},error,dexes.size());
}

void concurrent_opens(const std::vector<Bytes>& dexes){
    const auto apk=stored_apk(dexes);Engine engine;const auto expected=serial(engine,apk);
    Mode mode(4);std::vector<std::thread> threads;std::atomic<int> wrong{0};
    for(int i=0;i<4;++i)threads.emplace_back([&]{for(int n=0;n<10;++n)if(!(open(engine,apk)==expected))++wrong;});
    for(auto& thread:threads)thread.join();
    CHECK(wrong==0&&engine.idle());
}
// A fused batch scans the DEX entries on several threads. Rows, witnesses, counters and
// limits must match the one-thread scan and separate scalar runs, however many threads start.
std::string run_batch(dmg_snapshot* snapshot,const std::vector<dmg_query*>& queries,uint32_t flags){
    dmg_multi_options_v1 options{sizeof(options),DMG_ABI_VERSION,1u<<20,1000000,flags,0};
    dmg_multi_batch_v1* batch=nullptr;uint32_t failed=0;dmg_error error{};std::string out;
    const auto add=[&](uint64_t value){out+=std::to_string(value);out+=',';};
    const auto text=[&](const uint16_t* data,uint64_t size){add(size);for(uint64_t i=0;i<size;++i)add(data[i]);};
    const auto status=dmg_multi_execute_v1(snapshot,queries.data(),uint32_t(queries.size()),&options,&batch,&failed,&error);
    // One rule over its limit fails the whole batch and names that rule.
    if(status!=DMG_OK){CHECK(!batch);return "error "+std::to_string(status)+" rule "+std::to_string(failed)+" "+error.message;}
    for(uint32_t rule=0;rule<queries.size();++rule){
        dmg_result* result=nullptr;CHECK(dmg_multi_batch_get_result_v1(batch,rule,&result)==DMG_OK);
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
    dmg_multi_batch_release_v1(batch);return out;
}
void fused_queries(const std::vector<Bytes>& dexes){
    Engine engine;const auto apk=stored_apk(dexes);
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
}

int main(int argc,char** argv){
    CHECK(argc>=5);--argc;  // The last file is large enough for parsing to set the memory peak.
    std::vector<Bytes> dexes;for(int i=0;i<12;++i)dexes.push_back(load(argv[1+i%(argc-1)]));
    same_result(dexes);first_error(dexes);budget(dexes);budget(std::vector<Bytes>(12,load(argv[argc])));allocation_failures(dexes);descriptors(dexes);concurrent_opens(dexes);fused_queries(dexes);
    std::printf("parallel open OK, idle engine=%llu\n",static_cast<unsigned long long>(Engine().base));
}
