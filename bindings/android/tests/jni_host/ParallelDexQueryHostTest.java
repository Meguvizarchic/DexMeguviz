// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

import io.github.jichuo1.dexmeguviz.*;import java.io.File;import java.nio.charset.StandardCharsets;import java.util.*;import java.util.concurrent.atomic.AtomicInteger;
public final class ParallelDexQueryHostTest {
 static byte[] q(String s){return s.getBytes(StandardCharsets.UTF_8);}
 static String text(ParallelDexQuery.RuleResult value){
  if(value.kind==ParallelDexQuery.Kind.REFLECTION_METHOD_USES)return "reflection|"+value.reflection().snapshotId+'|'+value.reflection().executionStatus;
  var r=value.method();var out=new StringBuilder().append(r.queryId).append('|').append(r.snapshotId).append('|').append(r.executionStatus).append('|').append(r.coverage).append('|').append(r.decision).append('|').append(r.reason).append('|').append(r.visitedMethods).append('|').append(r.unknownRows);
  for(int i=0;i<r.candidateCount();++i){var c=r.candidate(i);out.append('|').append(c.methodIndex).append(',').append(c.codeOffset).append(',').append(c.owner).append(c.name).append(c.prototype);}return out.toString();
 }
 static List<List<String>> scan(File apk,TrustedApkDexSource.Limits limits,List<ParallelDexQuery.Rule> rules,boolean fuse,AtomicInteger opened)throws Exception {
  var result=ParallelDexQuery.map(apk,"fixture",TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,limits,rules,32L<<20,fuse,1L<<20,1000000L,(entry,snapshot,values)->{opened.incrementAndGet();var row=new ArrayList<String>();for(var v:values)row.add(text(v));return (List<String>)row;});
  var out=new ArrayList<List<String>>();for(var row:result.ordered)out.add(row.value);return out;
 }
 public static void main(String[] args)throws Exception {
  File apk=new File(args[0]);var limits=new TrustedApkDexSource.Limits(2,8,1<<20,100,8L<<20,4L<<20);
  byte[] first=q("{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":{\"name\":\"second\"}}");
  var rule=ParallelDexQuery.Rule.method(first);Arrays.fill(first,(byte)0);
  var second=ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"intent\":\"exists\",\"where\":{\"name\":\"absent\"}}"));
  var seen=new AtomicInteger();
  var result=ParallelDexQuery.map(apk,"fixture",TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,limits,Arrays.asList(rule,second),32L<<20,true,1L<<20,1000000L,(entry,snapshot,values)->{
   if(values.size()!=2||values.get(0).kind!=ParallelDexQuery.Kind.METHOD)throw new AssertionError("rule order");
   if(!values.get(0).method().snapshotId.equals(snapshot.info().snapshotId))throw new AssertionError("snapshot");seen.incrementAndGet();return snapshot.info().snapshotId;
  });
  if(result.sources!=2||seen.get()!=2||result.ordered.get(0).source.ordinal!=1||result.ordered.get(1).source.ordinal!=2||
     !result.ordered.get(0).source.inputSlot.equals("fixture")||result.ordered.get(0).value.equals(result.ordered.get(1).value))throw new AssertionError("source order or occurrence identity");
  byte[] reflection=java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[1]));
  var onlyReflection=ParallelDexQuery.map(apk,"fixture",TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,limits,
      Arrays.asList(ParallelDexQuery.Rule.reflectionMethodUses(reflection)),32L<<20,true,0,0,(entry,snapshot,values)->{
       if(values.size()!=1||values.get(0).kind!=ParallelDexQuery.Kind.REFLECTION_METHOD_USES||values.get(0).reflection().executionStatus!=0)throw new AssertionError("reflection");return values.get(0).reflection().snapshotId;});
  if(onlyReflection.sources!=2||onlyReflection.ordered.get(0).value.equals(onlyReflection.ordered.get(1).value))throw new AssertionError("reflection-only or source identity");
  try{var tooMany=new TrustedApkDexSource.Limits(17,8,1<<20,100,8L<<20,4L<<20);ParallelDexQuery.map(apk,"fixture",TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,tooMany,Arrays.asList(rule),32L<<20,true,0,0,(e,s,v)->0);throw new AssertionError("session capacity accepted");}catch(IllegalArgumentException expected){}
  var resource=new File(args[2]);var setLimits=new TrustedApkDexSource.SourceSetLimits(limits,3,4,24L<<20,8L<<20);
  var set=ParallelDexQuery.mapAll(Arrays.asList(new TrustedApkDexSource.Input(apk,"base",false),new TrustedApkDexSource.Input(resource,"res",true),new TrustedApkDexSource.Input(apk,"split",false)),
      TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,setLimits,Arrays.asList(rule),32L<<20,true,1L<<20,1000000L,(entry,snapshot,values)->snapshot.info().snapshotId);
  if(set.inputs.size()!=3||set.inputs.get(1).sources!=0||!set.inputs.get(1).allowNoDex||set.sources!=4)throw new AssertionError("resource split");
  if(!set.ordered.get(0).source.inputSlot.equals("base")||!set.ordered.get(2).source.inputSlot.equals("split")||set.ordered.get(0).source.inputIndex!=0||set.ordered.get(2).source.inputIndex!=2||set.ordered.get(0).value.equals(set.ordered.get(2).value))throw new AssertionError("split identity/order");
  var unicode=ParallelDexQuery.mapAll(Arrays.asList(new TrustedApkDexSource.Input(apk,"\uD800",false),new TrustedApkDexSource.Input(apk,"\uD801",false)),
      TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,new TrustedApkDexSource.SourceSetLimits(limits,2,4,24L<<20,8L<<20),Arrays.asList(rule),32L<<20,false,0,0,(entry,snapshot,values)->snapshot.info().snapshotId);
  if(!unicode.ordered.get(0).source.inputSlot.equals("\uD800")||!unicode.ordered.get(2).source.inputSlot.equals("\uD801")||unicode.ordered.get(0).value.equals(unicode.ordered.get(2).value))throw new AssertionError("unicode source identity");
  try {ParallelDexQuery.map(apk,"fixture",TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK,limits,Arrays.asList(rule),32L<<20,false,0,0,(entry,snapshot,values)->{throw new IllegalStateException("mapper sentinel");});throw new AssertionError("failure was lost");}
  catch(IllegalStateException expected){if(!expected.getMessage().equals("mapper sentinel"))throw expected;}
  // One scan of 128 rules returns what two scans of 64 return, and opens each DEX once.
  var many=new ArrayList<ParallelDexQuery.Rule>();for(int i=0;i<129;++i)many.add(i%4==1?ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":{\"using_strings\":{\"all\":[\"absent"+i+"\"]}}}")):i%3==0?rule:ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":{\"name\":\""+(i%3==1?"first":"absent"+i)+"\"}}")));
  // The string rules move into the first batch; every result must still belong to its own rule.
  if(!scan(apk,limits,many.subList(0,128),true,new AtomicInteger()).equals(scan(apk,limits,many.subList(0,128),false,new AtomicInteger())))throw new AssertionError("batch order changed results");
  // The batch bridge refuses this capability, so its batch runs rule by rule and must use the same places.
  var refused=new ArrayList<>(many.subList(0,128));refused.set(6,second);refused.set(5,ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"required_capabilities\":[\"entity_roots\"],\"where\":{\"using_strings\":{\"all\":[\"absent5\"]}}}")));
  if(!scan(apk,limits,refused,true,new AtomicInteger()).equals(scan(apk,limits,refused,false,new AtomicInteger())))throw new AssertionError("per-rule fallback changed results");
  // A rule that fails in that fallback must still fail as it does in the caller's batches.
  var failing=new ArrayList<ParallelDexQuery.Rule>();failing.add(ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"intent\":\"unique\",\"max_work\":1}")));
  for(int i=1;i<33;++i)failing.add(ParallelDexQuery.Rule.method(q("{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":{\"using_strings\":{\"all\":[\"absent"+i+"\"]}}}")));failing.add(refused.get(5));
  try{scan(apk,limits,failing,true,new AtomicInteger());throw new AssertionError("work limit ignored");}
  catch(MethodBatchQuery.Failure expected){if(expected.status!=4||expected.failureIndex!=0)throw new AssertionError("failure "+expected.status+"/"+expected.failureIndex);}
  // Reflection rules in between, exactly 33 rules, and more than one batch of rules that cannot fuse.
  var between=new ArrayList<ParallelDexQuery.Rule>();for(int i=0;i<40;++i){between.add(many.get(i));if(i%5==0)between.add(ParallelDexQuery.Rule.reflectionMethodUses(reflection));}
  for(List<ParallelDexQuery.Rule> some:Arrays.<List<ParallelDexQuery.Rule>>asList(between,many.subList(0,33),Collections.nCopies(40,second)))
   if(!scan(apk,limits,some,true,new AtomicInteger()).equals(scan(apk,limits,some,false,new AtomicInteger())))throw new AssertionError("planned batches changed results");
  for(boolean fuse:new boolean[]{true,false}){
   var once=new AtomicInteger();var twice=new AtomicInteger();var whole=scan(apk,limits,many.subList(0,128),fuse,once);
   var head=scan(apk,limits,many.subList(0,64),fuse,twice);var tail=scan(apk,limits,many.subList(64,128),fuse,twice);
   if(once.get()!=2||twice.get()!=4||whole.size()!=2)throw new AssertionError("DEX opened more than once");
   for(int i=0;i<whole.size();++i){var joined=new ArrayList<>(head.get(i));joined.addAll(tail.get(i));if(!joined.equals(whole.get(i)))throw new AssertionError("128 rules differ from two scans");}
  }
  try{scan(apk,limits,many,true,new AtomicInteger());throw new AssertionError("129 rules accepted");}catch(IllegalArgumentException expected){}
  System.out.println("PASS batch order, per-rule fallback, 128 rules in one scan, rule copy, duplicate-byte occurrences, resource/split, UTF16 slot, reflection-only, worker capacity and atomic failure");
 }
}
