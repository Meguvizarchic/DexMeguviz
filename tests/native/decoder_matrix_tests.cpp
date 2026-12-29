// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "format/instructions/decoder.hpp"
#include <array>
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace dexmeguviz::instructions;
#define CHECK(x) do{if(!(x))throw std::runtime_error("decoder matrix line "+std::to_string(__LINE__)+": " #x);}while(0)
// Decodes generated methods, most of them invalid, and compares a digest of every outcome
// with the one recorded from the decoder that checked each opcode by its number.
// Decoding without an instruction list must give the same facts, work and errors.
namespace {
struct Expected {const char* group;uint64_t facts,instructions;};
constexpr std::array expected{
    Expected{"operands 35",0x4e2188c8193872ebull,0xcb5f22573e3df384ull},
    Expected{"operands 38",0xfbf01e4eaa998adfull,0x62f11c05330b748full},
    Expected{"operands 39",0x273a4dac23d8665aull,0xa58498152c132897ull},
    Expected{"lengths",0x939018fbe3f8d674ull,0xb6fa635cc553f351ull},
    Expected{"limits",0xed7254322fb4fd78ull,0xad78902ea9ea982eull},
    Expected{"targets",0xafe0821283010f1dull,0x9078f16c692a28e0ull},
    Expected{"handlers",0xa78a6a519a7188e5ull,0x43b2d30edb406081ull}
};
struct Digest {uint64_t value=1469598103934665603ull;void add(uint64_t v){value=(value^v)*1099511628211ull;value^=value>>29;}};
struct Group {
    std::array<Digest,2> facts;Digest instructions;
    void run(const DecodeInput& input,DecodeOptions options){
        for(const bool keep:{true,false}){
            options.keep_instructions=keep;auto& d=facts[keep];
            try{
                const auto r=decode(input,options);
                d.add(r.code_units);d.add(r.payload_work);d.add(r.exception_work);d.add(r.validation_work);
                d.add(r.string_uses.size());for(const auto& x:r.string_uses){d.add(x.pc);d.add(x.string_index);d.add(x.opcode);}
                d.add(r.invoke_sites.size());for(const auto& x:r.invoke_sites){d.add(x.pc);d.add(x.index);d.add(x.extra_proto);d.add(x.opcode);d.add(uint64_t(x.reference_kind));}
                d.add(r.field_uses.size());for(const auto& x:r.field_uses){d.add(x.pc);d.add(x.field_index);d.add(x.opcode);}
                d.add(r.numeric_literals.size());for(const auto& x:r.numeric_literals){d.add(x.pc);d.add(x.bits);d.add(x.opcode);d.add(x.width_bits);d.add(uint64_t(x.kind));}
                d.add(r.array_elements.size());for(const auto& x:r.array_elements){d.add(x.pc);d.add(x.payload_pc);d.add(x.element_index);d.add(x.bits);d.add(x.width_bytes);}
                d.add(r.switch_cases.size());for(const auto& x:r.switch_cases){d.add(x.pc);d.add(x.payload_pc);d.add(x.target_pc);d.add(x.case_index);d.add(uint32_t(x.key));d.add(uint64_t(x.payload_kind));}
                d.add(r.branches.size());for(const auto& x:r.branches){d.add(x.pc);d.add(x.target_pc);d.add(x.opcode);d.add(uint64_t(x.kind));}
                d.add(r.method_constants.size());for(const auto& x:r.method_constants){d.add(x.pc);d.add(x.index);d.add(x.destination);d.add(x.opcode);d.add(uint64_t(x.domain));}
                d.add(r.type_uses.size());for(const auto& x:r.type_uses){d.add(x.pc);d.add(x.type_index);d.add(x.opcode);}
                if(!keep){CHECK(r.instructions.empty());continue;}
                instructions.add(r.instructions.size());for(const auto& x:r.instructions){instructions.add(x.pc);instructions.add(x.width);instructions.add(x.opcode);instructions.add(uint64_t(x.payload_kind));}
            }catch(const DecodeError& e){d.add(uint64_t(e.code));d.add(e.dex_offset);d.add(e.dex_pc);}
        }
    }
};
constexpr uint32_t everything=strings|invokes|fields|numeric|array_data|switch_targets|branch_targets|method_constants|type_uses;
DecodeOptions demand(uint32_t mask){DecodeOptions o;o.demand_mask=mask;return o;}
struct Code {
    std::vector<uint8_t> bytes;
    void u16(uint32_t v){bytes.push_back(uint8_t(v));bytes.push_back(uint8_t(v>>8));}
    Code(uint32_t registers,uint32_t outgoing,const std::vector<uint16_t>& units,uint32_t tries=0){
        for(const uint32_t v:{registers,0u,outgoing,tries,0u,0u,uint32_t(units.size()),0u})u16(v);
        for(const auto v:units)u16(v);
    }
};
// Every opcode with operands around small register files and tables.
Group operands(uint32_t version){
    Group g;
    for(uint32_t op=0;op<256;++op)for(const uint32_t high:{0u,1u,2u,0x0fu,0x10u,0x12u,0x21u,0x50u,0x60u,0xf0u,0xffu})
        for(const uint32_t registers:{1u,2u,16u,256u})for(const uint32_t next:{0u,1u,0x0f01u,0xffffu}){
            const uint32_t first=op|(high<<8);const Code code(registers,first%7,{uint16_t(first),uint16_t(next),uint16_t(next>>4),1,0,0x000e});
            g.run({code.bytes,0,version,{2,3,2,2,2,1,1}},demand(everything));
        }
    return g;
}
// Streams that end inside an instruction.
Group lengths(){
    Group g;
    for(uint32_t op=0;op<256;++op)for(uint32_t length=1;length<=5;++length)for(uint32_t before=0;before<3;++before){
        std::vector<uint16_t> units(before,0);units.push_back(uint16_t(op));units.resize(before+length,0);const Code code(4,4,units);
        for(const uint32_t version:{35u,39u})g.run({code.bytes,0,version,{1,1,1,1,1,1,1}},demand(everything));
    }
    return g;
}
// Limits just below, at and above what a method needs.
Group limits(){
    Group g;
    for(uint32_t count=1;count<=40;++count){
        std::vector<uint16_t> units(count-1,0x0012);units.push_back(0x000e);const Code code(1,0,units);const DecodeInput input{code.bytes,0,35,{}};
        for(uint32_t limit=0;limit<=count+2;++limit){
            DecodeOptions o;o.max_instructions=limit;g.run(input,o);o={};o.max_code_units=limit;g.run(input,o);o={};o.max_validation_work=limit;g.run(input,o);
        }
    }
    return g;
}
// Branch and payload targets before, inside, at and after every item of a small method.
Group targets(){
    Group g;
    for(const uint32_t op:{0x26u,0x28u,0x29u,0x2au,0x2bu,0x2cu,0x32u,0x3du})for(const uint32_t kind:{1u,2u,3u})for(int to=-5;to<=24;++to)for(const int landing:{-4,0,1,3,4,5,9,20}){
        const uint32_t offset=uint32_t(to),land=uint32_t(landing);std::vector<uint16_t> units{0x0013,1};
        if(op==0x28)units.push_back(uint16_t(op|(offset<<8)));
        else{units.push_back(uint16_t(op));units.push_back(uint16_t(offset));if(op!=0x29&&op<0x32)units.push_back(uint16_t(offset>>16));}
        units.push_back(0x000e);if(units.size()&1)units.push_back(0);units.push_back(uint16_t(kind<<8));
        const uint16_t low=uint16_t(land),high=uint16_t(land>>16);
        if(kind==1)units.insert(units.end(),{2,5,0,low,high,2,0});
        else if(kind==2)units.insert(units.end(),{2,5,0,7,0,low,high,2,0});
        else units.insert(units.end(),{2,3,0,low,4,5});
        units.push_back(0x000e);const Code code(4,0,units);
        for(const uint32_t mask:{0u,everything})for(const uint64_t work:{uint64_t{15},uint64_t{17},UINT64_MAX}){auto o=demand(mask);o.max_validation_work=work;g.run({code.bytes,0,35,{}},o);}
    }
    return g;
}
// Protected ranges and handlers around instruction boundaries.
Group handlers(){
    Group g;
    for(uint32_t begin=0;begin<=9;++begin)for(uint32_t length=0;length<=9;++length)for(uint32_t handler=0;handler<=9;++handler)for(uint32_t offset=0;offset<=3;++offset){
        Code code(2,0,{0x0013,1,0x000e,0,0x0100,0,0,0},1);for(const uint32_t v:{begin,0u,length,offset})code.u16(v);
        for(const uint32_t v:{1u,1u,0u,handler})code.bytes.push_back(uint8_t(v));
        g.run({code.bytes,0,35,{1,1,0,0,0,0,0}},{});
    }
    return g;
}
}
int main(int argc,char** argv){try{
    const std::array<std::pair<const char*,Group>,7> groups{{{"operands 35",operands(35)},{"operands 38",operands(38)},{"operands 39",operands(39)},{"lengths",lengths()},{"limits",limits()},{"targets",targets()},{"handlers",handlers()}}};
    const bool print=argc==2&&std::string(argv[1])=="print";size_t at=0;
    for(const auto& [name,g]:groups){
        if(print){std::printf("    Expected{\"%s\",0x%016llxull,0x%016llxull},\n",name,static_cast<unsigned long long>(g.facts[1].value),static_cast<unsigned long long>(g.instructions.value));continue;}
        CHECK(at<expected.size());const auto& e=expected[at++];if(std::string(e.group)!=name||e.facts!=g.facts[1].value||e.instructions!=g.instructions.value)throw std::runtime_error(std::string("decoder outcomes changed: ")+name);
        if(g.facts[0].value!=g.facts[1].value)throw std::runtime_error(std::string("outcomes differ without an instruction list: ")+name);
    }
    if(!print){CHECK(at==expected.size());std::cout<<"PASS decoder matrix: "<<at<<" groups, with and without an instruction list\n";}
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
