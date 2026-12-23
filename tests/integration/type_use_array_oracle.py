# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

import pathlib,json,hashlib,subprocess,sys,struct,zlib
if len(sys.argv)!=5:raise SystemExit('usage: oracle CLI DEX EXPECTED_JSON OUTPUT_DIR')
exe=pathlib.Path(sys.argv[1]);dex=pathlib.Path(sys.argv[2]);expected=pathlib.Path(sys.argv[3]);out=pathlib.Path(sys.argv[4]);out.mkdir(parents=True,exist_ok=False);sha=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest();inputs=[exe,dex,expected,pathlib.Path(__file__)];before={str(p.resolve()):sha(p) for p in inputs};model=json.loads(expected.read_text());assert sha(dex)==model['dex_sha256']
q={'schema_version':1,'required_capabilities':['type_uses'],'relation':{'op':'scan','relation':'type_uses','where':{'target_descriptor':'[Ljava/lang/Object;'}},'max_results':100};qp=out/'query.json';qp.write_text(json.dumps(q));records=[]
def run(name,input_path):
 argv=[str(exe),'query',str(input_path),'--query',str(qp),'--json','--dex-checksums'];p=subprocess.run(argv,capture_output=True);(out/(name+'.stdout')).write_bytes(p.stdout);(out/(name+'.stderr')).write_bytes(p.stderr);records.append({'name':name,'argv':argv,'exit_code':p.returncode,'stdout_sha256':hashlib.sha256(p.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(p.stderr).hexdigest()});return p
p=run('positive',dex);assert p.returncode==0,(p.stdout,p.stderr);v=json.loads(p.stdout);assert v['profile']=='dex-query-type-uses-v21' and v['coverage']=='Complete';actual=[(x['caller_name'],x['dex_pc'],x['opcode'],x['target_index'],x['target_descriptor']) for x in v['candidates']];assert sorted(actual)==sorted(map(tuple,model['events'])),actual
ranged=next(x for x in v['candidates'] if x['opcode']==0x25);b=bytearray(dex.read_bytes());offset=ranged['code_offset']+16+ranged['dex_pc']*2+2;struct.pack_into('<H',b,offset,0xffff);b[12:32]=hashlib.sha1(b[32:]).digest();struct.pack_into('<I',b,8,zlib.adler32(b[12:])&0xffffffff);bad=out/'invalid-type-index.dex';bad.write_bytes(b);negative=run('invalid-type-index',bad);assert negative.returncode!=0 and b'CorruptInput' in negative.stdout,(negative.returncode,negative.stdout,negative.stderr)
assert before=={str(p.resolve()):sha(p) for p in inputs};(out/'summary.json').write_text(json.dumps({'status':'passed','scope':'self-authored D8 35c/3rc and independently patched bad type index; no ART','inputs_before':before,'inputs_after':{str(p.resolve()):sha(p) for p in inputs},'events':actual,'commands':records},indent=2));print('PASS D8 filled-new-array and range with invalid index rejection')
