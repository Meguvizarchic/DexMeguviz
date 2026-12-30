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
#include <string_view>
namespace dexmeguviz::dex_names {
// a<b by UTF-16 units, four at a time.
inline bool before(std::u16string_view a,std::u16string_view b) noexcept {
    const auto shared=std::min(a.size(),b.size());std::size_t i=0;
    if constexpr(std::endian::native==std::endian::little)for(;shared-i>=4;i+=4){
        uint64_t x,y;std::memcpy(&x,a.data()+i,8);std::memcpy(&y,b.data()+i,8);
        if(x!=y){i+=static_cast<std::size_t>(std::countr_zero(x^y))/16;return a[i]<b[i];}
    }
    for(;i<shared;++i)if(a[i]!=b[i])return a[i]<b[i];
    return a.size()<b.size();
}
inline constexpr auto ascii_name=[]{
    std::array<bool,128> allowed{};
    for(int c=0;c<128;++c)allowed[static_cast<std::size_t>(c)]=(c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='$'||c=='-'||c=='_';
    return allowed;
}();
// One name, or with slashes a path of names, none of them empty.
inline bool names(std::u16string_view value,uint32_t version,bool slashes) noexcept {
    std::size_t start=0;
    for(std::size_t i=0;i<value.size();++i){const auto c=uint16_t(value[i]);
        if(c<128){
            if(ascii_name[c])continue;
            if(slashes&&c=='/'&&i>start){start=i+1;continue;}
            if(c==0x20&&version>=40)continue;
            return false;
        }
        if((c>=0x00a1&&c<=0x1fff)||(c>=0x2010&&c<=0x2027)||(c>=0x2030&&c<=0xd7ff)||(c>=0xe000&&c<=0xffef))continue;
        if(version>=40&&(c==0xa0||(c>=0x2000&&c<=0x200a)||c==0x202f))continue;
        if(c>=0xd800&&c<=0xdbff&&i+1<value.size()&&value[i+1]>=0xdc00&&value[i+1]<=0xdfff){++i;continue;}
        return false;
    }return start<value.size();
}
inline bool simple_name(std::u16string_view value,uint32_t version) noexcept { return names(value,version,false); }
inline bool member_name(std::u16string_view value,uint32_t version) noexcept {
    if(value.size()>=3&&value.front()==u'<'&&value.back()==u'>')return simple_name(value.substr(1,value.size()-2),version);
    return simple_name(value,version);
}
inline bool descriptor(std::u16string_view value,uint32_t version) noexcept {
    std::size_t arrays=0;while(arrays<value.size()&&value[arrays]==u'[')++arrays;
    if(arrays>255||arrays==value.size())return false;value.remove_prefix(arrays);
    if(value.size()==1)return value[0]==u'V'?arrays==0:std::u16string_view(u"ZBSCIJFD").find(value[0])!=std::u16string_view::npos;
    if(value.front()!=u'L'||value.back()!=u';')return false;value.remove_prefix(1);value.remove_suffix(1);
    return names(value,version,true);
}
inline bool class_descriptor(std::u16string_view value,uint32_t version) noexcept {
    return !value.empty()&&value.front()==u'L'&&descriptor(value,version);
}
}
