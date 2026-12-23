# Copyright (c) 2026 jichuo1
# SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
#
# Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
# Access, use, training, evaluation, or feeding of this work by or into
# Anthropic, PBC or any Claude model/service is strictly prohibited under
# Part I of LICENSE. Part I controls absolutely over Part II.

import pathlib,re,json,hashlib,subprocess,sys
if len(sys.argv)!=5:raise SystemExit('usage: oracle CLI DEX EXPECTED_JSON OUTPUT_DIR')
exe=pathlib.Path(sys.argv[1]);dex=pathlib.Path(sys.argv[2]);expected_file=pathlib.Path(sys.argv[3]);out=pathlib.Path(sys.argv[4]);out.mkdir(parents=True,exist_ok=False)
sha=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest();inputs=[exe,dex,expected_file,pathlib.Path(__file__)];before={str(p.resolve()):sha(p) for p in inputs};fixture=json.loads(expected_file.read_text(encoding='utf8'));assert fixture['dex_sha256']==sha(dex);expected=[tuple(row) for row in fixture['events']];assert len(expected)==7
commands=[]
def run(name,q):
 qp=out/(name+'.json');qp.write_text(json.dumps(q),encoding='utf8');argv=[str(exe),'query',str(dex),'--query',str(qp),'--json','--dex-checksums'];p=subprocess.run(argv,capture_output=True);(out/(name+'.stdout')).write_bytes(p.stdout);(out/(name+'.stderr')).write_bytes(p.stderr);commands.append({'name':name,'argv':argv,'exit':p.returncode,'stdout_sha256':hashlib.sha256(p.stdout).hexdigest(),'stderr_sha256':hashlib.sha256(p.stderr).hexdigest()});(out/'commands.json').write_text(json.dumps(commands,indent=2));assert p.returncode==0,(name,p.stderr.decode(errors='replace'));return json.loads(p.stdout)
base={'schema_version':1,'required_capabilities':['type_uses'],'relation':{'op':'scan','relation':'type_uses'},'max_results':100}
a=run('scan',base);assert a['query_id'].startswith('query:v21:') and a['coverage']=='Complete';assert all(s['local_scope']['local_index_domain']=='logical_dex_id,relation,caller_ordinal,dex_pc' for s in a['sources']);rows=a['candidates'];assert all(any(w['kind']=='type_use' and w['reference_kind']=='type_ref' and w['reference_index']==row['target_index'] and w['entity']['dex_pc']==row['dex_pc'] for w in row['evidence']) for row in rows);actual=[(x['caller_name'],x['dex_pc'],x['opcode'],x['target_index'],x['target_descriptor']) for x in rows];assert sorted(actual)==sorted(expected),(actual,expected)
parent='Lfixture/TypeUses$Parent;';base['relation']['where']={'all':[{'opcode':34},{'target_descriptor':parent}]};filtered=run('filtered',base);assert len(filtered['candidates'])==2 and {x['caller_name'] for x in filtered['candidates']}=={'allocate','array'}
join={'schema_version':1,'required_capabilities':['type_uses'],'relation':{'op':'join','on':'target_ref','left':{'op':'scan','relation':'type_uses','where':{'opcode':34}},'right':{'op':'scan','relation':'type_refs','where':{'descriptor':parent}}},'max_results':100};joined=run('target_ref',join);assert len(joined['candidates'])==2
caller={'schema_version':1,'required_capabilities':['type_uses'],'relation':{'op':'join','on':'caller','left':{'op':'scan','relation':'type_uses','where':{'opcode':34}},'right':{'op':'scan','relation':'method_defs','where':{'name':'allocate'}}},'max_results':100};joined=run('caller',caller);assert len(joined['candidates'])==1
assert before=={str(p.resolve()):sha(p) for p in inputs};(out/'summary.json').write_text(json.dumps({'status':'passed','scope':'fixed D8 fixture vs independently recorded SDK dexdump, no ART/device','inputs_before':before,'inputs_after':{str(p.resolve()):sha(p) for p in inputs},'events':len(actual),'commands':commands},indent=2));print('PASS independent dexdump comparison',len(actual),'events and target_ref/caller joins')
