// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "dexmeguviz/dexmeguviz.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"scoped job line %d: %s\n",__LINE__,#x);return 1;}}while(0)
static const char* q_missing="{\"schema_version\":1,\"relation\":\"class_defs\",\"required_capabilities\":[\"class_annotation_static\"],\"scope\":{\"slots\":[\"one\",\"two\"]},\"where\":{\"annotation\":{\"type\":\"Lfixture/Complex;\",\"element\":{\"name\":\"absent\",\"int\":0}}}}";
static const char* q_match="{\"schema_version\":1,\"relation\":\"class_defs\",\"required_capabilities\":[\"class_annotation_static\"],\"scope\":{\"slots\":[\"one\",\"two\"]},\"where\":{\"annotation\":{\"type\":\"Lfixture/Complex;\",\"element\":{\"name\":\"n\",\"int\":-7}}}}";
static const char* q_empty="{\"schema_version\":1,\"relation\":\"class_defs\",\"required_capabilities\":[\"class_annotation_static\"],\"scope\":{\"slots\":[]},\"where\":{\"annotation\":{\"type\":\"Lfixture/Complex;\"}}}";
static const char* q_budget="{\"schema_version\":1,\"relation\":\"class_defs\",\"max_work\":1,\"required_capabilities\":[\"class_annotation_static\"],\"scope\":{\"slots\":[\"one\"]},\"where\":{\"annotation\":{\"type\":\"Lfixture/Complex;\"}}}";
static const char* q_old="{\"schema_version\":1,\"relation\":\"class_defs\"}";
int main(int argc,char** argv){dmg_engine* e=NULL;dmg_snapshot* s=NULL;dmg_query* q=NULL;dmg_job* job=NULL;dmg_error error={0};dmg_relation_job_status state={0};dmg_job_terminal_scope_v1 scope;dmg_source_spec spec[2]={{0},{0}};dmg_source_set_options options={sizeof(options),DMG_ABI_VERSION,"scope-proof",1,8,1u<<20};dmg_job_options jo={sizeof(jo),DMG_ABI_VERSION,1,1,0};FILE* f;long size;uint8_t* bytes;unsigned i;uint32_t source;
 CHECK(argc==2);f=fopen(argv[1],"rb");CHECK(f&&fseek(f,0,SEEK_END)==0);size=ftell(f);CHECK(size>0&&fseek(f,0,SEEK_SET)==0);bytes=(uint8_t*)malloc((size_t)size);CHECK(bytes&&fread(bytes,1,(size_t)size,f)==(size_t)size);fclose(f);CHECK(dmg_engine_create(NULL,&e,&error)==DMG_OK);
 for(i=0;i<2;i++){spec[i].struct_size=sizeof(spec[i]);spec[i].abi_version=DMG_ABI_VERSION;spec[i].format=DMG_INPUT_RAW_DEX;spec[i].data=bytes;spec[i].size=(uint64_t)size;spec[i].slot_key=i?"two":"one";spec[i].role="base";}
 CHECK(dmg_snapshot_open_sources(e,spec,2,&options,&s,&error)==DMG_OK);free(bytes);
 CHECK(dmg_query_compile_json(e,(const uint8_t*)q_missing,strlen(q_missing),&q,&error)==DMG_OK);CHECK(dmg_job_start(s,q,&jo,&job,&error)==DMG_OK);CHECK(dmg_job_wait_relation(job,10000,&state,sizeof(state))==DMG_OK&&state.terminal&&state.outcome.execution_status==DMG_OK&&state.outcome.unknown_rows==2);
 memset(&scope,0x5a,sizeof(scope));CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope)-1)==DMG_INVALID_ARGUMENT&&((unsigned char*)&scope)[0]==0x5a);
 CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_OK&&scope.scope_complete==1&&scope.source_count==2);CHECK(dmg_job_get_terminal_scope_source_v1(job,0,&source)==DMG_OK&&source==0);CHECK(dmg_job_get_terminal_scope_source_v1(job,1,&source)==DMG_OK&&source==1);
 source=0x5a5a5a5a;CHECK(dmg_job_get_terminal_scope_source_v1(job,2,&source)==DMG_INVALID_ARGUMENT&&source==0x5a5a5a5a);dmg_job_release(job);dmg_query_release(q);job=NULL;q=NULL;
 CHECK(dmg_query_compile_json(e,(const uint8_t*)q_empty,strlen(q_empty),&q,&error)==DMG_OK);CHECK(dmg_job_start(s,q,&jo,&job,&error)==DMG_OK);CHECK(dmg_job_wait_relation(job,10000,&state,sizeof(state))==DMG_OK&&state.terminal&&state.outcome.execution_status==DMG_OK);CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_OK&&scope.source_count==0&&scope.scope_complete==1);dmg_job_release(job);dmg_query_release(q);job=NULL;q=NULL;
 CHECK(dmg_query_compile_json(e,(const uint8_t*)q_match,strlen(q_match),&q,&error)==DMG_OK);CHECK(dmg_job_start(s,q,&jo,&job,&error)==DMG_OK);CHECK(dmg_job_wait_relation(job,1000,&state,sizeof(state))==DMG_NOT_READY&&!state.terminal);memset(&scope,0x5a,sizeof(scope));CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_NOT_READY&&((unsigned char*)&scope)[0]==0x5a);dmg_job_cancel(job);CHECK(dmg_job_wait_relation(job,10000,&state,sizeof(state))==DMG_OK&&state.terminal&&state.outcome.execution_status==DMG_CANCELLED);CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_CANCELLED&&((unsigned char*)&scope)[0]==0x5a);dmg_job_release(job);dmg_query_release(q);job=NULL;q=NULL;
 CHECK(dmg_query_compile_json(e,(const uint8_t*)q_budget,strlen(q_budget),&q,&error)==DMG_OK);CHECK(dmg_job_start(s,q,&jo,&job,&error)==DMG_OK);CHECK(dmg_job_wait_relation(job,10000,&state,sizeof(state))==DMG_OK&&state.terminal&&state.outcome.execution_status==DMG_BUDGET_EXCEEDED);memset(&scope,0x5a,sizeof(scope));CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_BUDGET_EXCEEDED&&((unsigned char*)&scope)[0]==0x5a);dmg_job_release(job);dmg_query_release(q);job=NULL;q=NULL;
 CHECK(dmg_query_compile_json(e,(const uint8_t*)q_old,strlen(q_old),&q,&error)==DMG_OK);CHECK(dmg_job_start(s,q,&jo,&job,&error)==DMG_OK);memset(&scope,0x5a,sizeof(scope));CHECK(dmg_job_get_terminal_scope_v1(job,&scope,sizeof(scope))==DMG_UNSUPPORTED&&((unsigned char*)&scope)[0]==0x5a);dmg_job_cancel(job);dmg_job_release(job);dmg_query_release(q);
 dmg_snapshot_release(s);dmg_engine_release(e);puts("PASS scoped annotation Job terminal proof, empty, Unknown, cancel and old profile");return 0;}
