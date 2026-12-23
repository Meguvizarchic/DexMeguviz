// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "dexmeguviz/method_parameters_v1.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do{if(!(x)){fprintf(stderr,"check failed at line %d: %s\n",__LINE__,#x);return 1;}}while(0)
static uint8_t* load(const char* path,uint64_t* size){FILE* f=fopen(path,"rb");long n;uint8_t* bytes;if(!f)return NULL;if(fseek(f,0,SEEK_END)!=0||(n=ftell(f))<=0||fseek(f,0,SEEK_SET)!=0){fclose(f);return NULL;}bytes=(uint8_t*)malloc((size_t)n);if(!bytes){fclose(f);return NULL;}if(fread(bytes,1,(size_t)n,f)!=(size_t)n){fclose(f);free(bytes);return NULL;}fclose(f);*size=(uint64_t)n;return bytes;}
static int ascii(const uint16_t* text,uint64_t n,const char* expected){size_t len=strlen(expected);if(!text||n!=len)return 0;for(size_t i=0;i<len;i++)if(text[i]!=(uint8_t)expected[i])return 0;return 1;}
static dmg_status open_file(dmg_engine* engine,const char* path,dmg_snapshot** out){uint64_t n=0;uint8_t* b=load(path,&n);dmg_error error={0};dmg_open_options options={0};dmg_status status;if(!b)return DMG_INVALID_ARGUMENT;options.struct_size=sizeof(options);options.abi_version=DMG_ABI_VERSION;options.max_source_bytes=64uLL<<20;options.source_namespace="parameter-fixture";options.slot_key="fixture";status=dmg_snapshot_open_copy_in(engine,b,n,&options,out,&error);free(b);return status;}
int main(int argc,char** argv){
    dmg_engine* engine=NULL;dmg_snapshot *named=NULL,*stripped=NULL,*noindex=NULL,*mismatch=NULL;dmg_method_parameters_v1 *result=NULL,*held=NULL;dmg_method_parameters_info_v1 info={0};dmg_method_parameter_v1 row={0};dmg_parameter_text_v1 ret={0};dmg_source_info source={0};dmg_error error={0};
    dmg_engine_options eo={0};dmg_method_parameters_options_v1 opt={0},small;CHECK(argc==5);CHECK(strstr(dmg_capabilities(),"method-parameters-static-v1")!=NULL);
    eo.struct_size=sizeof(eo);eo.abi_version=DMG_ABI_VERSION;eo.owned_bytes_limit=256uLL<<20;eo.max_source_bytes=64uLL<<20;eo.max_jobs=1;CHECK(dmg_engine_create(&eo,&engine,&error)==DMG_OK);
    CHECK(open_file(engine,argv[1],&named)==DMG_OK&&open_file(engine,argv[2],&stripped)==DMG_OK&&open_file(engine,argv[3],&noindex)==DMG_OK&&open_file(engine,argv[4],&mismatch)==DMG_OK);
    opt.struct_size=sizeof(opt);opt.abi_version=DMG_ABI_VERSION;opt.max_parameters=128;opt.max_text_units=4096;opt.max_work=100000;
    CHECK(dmg_snapshot_get_method_parameters_v1(named,0,2,&opt,&held,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(held,&info,sizeof(info))==DMG_OK);
    CHECK(info.debug_state==DMG_PARAMETER_DEBUG_PRESENT&&info.parameter_count==2&&info.method_ref==2&&info.method_ordinal!=UINT32_MAX&&info.debug_offset>0&&info.work_units>0&&info.snapshot_id);
    CHECK(dmg_method_parameters_get_source_v1(held,&source,sizeof(source))==DMG_OK&&source.source_index==0);
    CHECK(dmg_method_parameters_get_return_type_v1(held,&ret,sizeof(ret))==DMG_OK&&ascii(ret.value,ret.length,"J"));
    CHECK(dmg_method_parameters_get_parameter_v1(held,0,&row,sizeof(row))==DMG_OK&&row.ordinal==0&&row.name_state==DMG_PARAMETER_NAME_PRESENT&&row.name_length==1&&row.name[0]==0x96ea&&ascii(row.type_descriptor,row.type_descriptor_length,"Ljava/lang/String;"));
    CHECK(dmg_method_parameters_get_parameter_v1(held,1,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_PRESENT&&ascii(row.name,row.name_length,"count")&&ascii(row.type_descriptor,row.type_descriptor_length,"J"));
    memset(&row,0x5a,sizeof(row));CHECK(dmg_method_parameters_get_parameter_v1(held,0,&row,sizeof(row)-1)==DMG_INVALID_ARGUMENT);for(size_t i=0;i<sizeof(row);++i)CHECK(((uint8_t*)&row)[i]==0x5a);
    CHECK(dmg_snapshot_get_method_parameters_v1(stripped,0,2,&opt,&result,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(result,&info,sizeof(info))==DMG_OK&&info.debug_state==DMG_PARAMETER_DEBUG_NOT_PRESENT&&info.parameter_count==2);CHECK(dmg_method_parameters_get_parameter_v1(result,0,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_UNKNOWN&&row.name==NULL&&ascii(row.type_descriptor,row.type_descriptor_length,"Ljava/lang/String;"));dmg_method_parameters_release_v1(result);result=NULL;
    for(uint32_t method=1;method<=3;method+=2){CHECK(dmg_snapshot_get_method_parameters_v1(named,0,method,&opt,&result,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(result,&info,sizeof(info))==DMG_OK&&info.debug_state==DMG_PARAMETER_DEBUG_NO_BODY&&info.parameter_count==1);CHECK(dmg_method_parameters_get_parameter_v1(result,0,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_UNKNOWN&&row.name==NULL);dmg_method_parameters_release_v1(result);result=NULL;}
    CHECK(dmg_snapshot_get_method_parameters_v1(named,0,5,&opt,&result,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(result,&info,sizeof(info))==DMG_OK&&info.debug_state==DMG_PARAMETER_DEBUG_NO_DEFINITION&&info.method_ordinal==UINT32_MAX&&info.parameter_count==1);CHECK(dmg_method_parameters_get_parameter_v1(result,0,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_UNKNOWN&&ascii(row.type_descriptor,row.type_descriptor_length,"Ljava/lang/String;"));dmg_method_parameters_release_v1(result);result=NULL;
    CHECK(dmg_snapshot_get_method_parameters_v1(named,0,4,&opt,&result,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(result,&info,sizeof(info))==DMG_OK&&info.debug_state==DMG_PARAMETER_DEBUG_PRESENT&&info.parameter_count==0);CHECK(dmg_method_parameters_get_parameter_v1(result,0,&row,sizeof(row))==DMG_INVALID_ARGUMENT);dmg_method_parameters_release_v1(result);result=NULL;
    CHECK(dmg_snapshot_get_method_parameters_v1(noindex,0,0,&opt,&result,&error)==DMG_OK);CHECK(dmg_method_parameters_get_info_v1(result,&info,sizeof(info))==DMG_OK&&info.debug_state==DMG_PARAMETER_DEBUG_PRESENT&&info.parameter_count==1);CHECK(dmg_method_parameters_get_parameter_v1(result,0,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_NO_INDEX&&row.name==NULL&&ascii(row.type_descriptor,row.type_descriptor_length,"D"));dmg_method_parameters_release_v1(result);result=NULL;
    result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(mismatch,0,0,&opt,&result,&error)==DMG_CORRUPT_INPUT&&result==NULL);
    small=opt;small.max_parameters=1;result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(named,0,2,&small,&result,&error)==DMG_BUDGET_EXCEEDED&&result==NULL);
    small=opt;small.max_work=1;result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(named,0,2,&small,&result,&error)==DMG_BUDGET_EXCEEDED&&result==NULL);
    small=opt;small.max_text_units=1;result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(named,0,2,&small,&result,&error)==DMG_BUDGET_EXCEEDED&&result==NULL);
    result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(named,0,UINT32_MAX,&opt,&result,&error)==DMG_INVALID_ARGUMENT&&result==NULL);
    dmg_snapshot_close(named);result=(dmg_method_parameters_v1*)(uintptr_t)1;CHECK(dmg_snapshot_get_method_parameters_v1(named,0,2,&opt,&result,&error)==DMG_CLOSED&&result==NULL);dmg_snapshot_release(named);
    CHECK(dmg_method_parameters_get_parameter_v1(held,0,&row,sizeof(row))==DMG_OK&&row.name_state==DMG_PARAMETER_NAME_PRESENT&&row.name[0]==0x96ea);dmg_method_parameters_retain_v1(held);dmg_method_parameters_release_v1(held);dmg_method_parameters_release_v1(held);
    dmg_snapshot_release(stripped);dmg_snapshot_release(noindex);dmg_snapshot_release(mismatch);dmg_engine_release(engine);puts("PASS method parameter metadata: names/unknown/no-index/external/budgets/lifetime");return 0;
}
