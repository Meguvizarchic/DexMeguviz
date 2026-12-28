# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

"""Check accepted module variant shapes and targeted mutations; no build inputs needed."""
import copy,hashlib,json,sys

sys.dont_write_bytecode=True
from verify_aar import check_publication

AAR=b'synthetic aar bytes';BASE='demo-1.0'
POM=(b'<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>g</groupId><artifactId>demo</artifactId>'
     b'<version>1.0</version><packaging>aar</packaging></project>')


def library(name,usage):
    file={'name':BASE+'.aar','url':BASE+'.aar','size':len(AAR),'sha256':hashlib.sha256(AAR).hexdigest()}
    return {'name':name,'attributes':{'org.gradle.category':'library','org.gradle.usage':usage},'files':[file]}


def documentation(name,docstype):
    jar=BASE+'-'+docstype+'.jar'
    return {'name':name,'attributes':{'org.gradle.category':'documentation','org.gradle.docstype':docstype,'org.gradle.usage':'java-runtime'},
            'files':[{'name':jar,'url':jar,'size':1,'sha256':'0'*64}]}


def accepted(variants):
    data={'formatVersion':'1.1','component':{'group':'g','module':'demo','version':'1.0'},'variants':variants}
    try:check_publication(POM,json.dumps(data).encode(),AAR);return True
    except ValueError:return False


two=[library('api','java-api'),library('runtime','java-runtime')]
four=two+[documentation('sources','sources'),documentation('javadoc','javadoc')]
if not accepted(two) or not accepted(four):raise SystemExit('valid module shape rejected')


def mutate(index,change):
    variants=copy.deepcopy(four);change(variants[index]);return variants


cases={
    'no-documentation-pair':four[:3],
    'documentation-only':four[2:],
    'extra-library':two+[library('api2','java-api'),library('runtime2','java-runtime')],
    'duplicate-docstype':four[:3]+[documentation('sources2','sources')],
    'duplicate-name':mutate(3,lambda v:v.update(name='sources')),
    'unknown-docstype':mutate(2,lambda v:v['attributes'].update({'org.gradle.docstype':'samples'})),
    'documentation-api-usage':mutate(2,lambda v:v['attributes'].update({'org.gradle.usage':'java-api'})),
    'documentation-dependency':mutate(2,lambda v:v.update(dependencies=[{'group':'x','module':'y'}])),
    'documentation-redirect':mutate(3,lambda v:v.update({'available-at':{'url':'x'}})),
    'documentation-url':mutate(2,lambda v:v['files'][0].update(url='../'+BASE+'-sources.jar')),
    'documentation-hash':mutate(3,lambda v:v['files'][0].update(sha256='x')),
    'documentation-size':mutate(3,lambda v:v['files'][0].update(size=0)),
    'documentation-as-aar':mutate(2,lambda v:v['files'][0].update(name=BASE+'.aar',url=BASE+'.aar')),
    'library-hash':mutate(0,lambda v:v['files'][0].update(sha256='0'*64)),
    'library-dependency':mutate(1,lambda v:v.update(dependencies=[{'group':'x','module':'y'}])),
}
for label,variants in cases.items():
    if accepted(variants):raise SystemExit('mutation accepted: '+label)
print('PASS module variants: 2 valid shapes,',len(cases),'mutations rejected')
