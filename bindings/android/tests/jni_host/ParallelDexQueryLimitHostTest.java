// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

import io.github.jichuo1.dexmeguviz.*;import java.io.File;import java.util.ArrayList;import java.util.concurrent.atomic.AtomicInteger;
/** Grouping can push one batch over its combined row limit although the caller's batches fit. */
public final class ParallelDexQueryLimitHostTest {
 static ParallelDexQuery.Rule rule(String rest){return ParallelDexQuery.Rule.method(ParallelDexQueryHostTest.q("{\"schema_version\":1,\"relation\":\"method_defs\""+rest+"}"));}
 public static void main(String[] args)throws Exception {
  byte[] large=java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(args[0]));final int rows;try(var one=NativeEngine.openRawDex(large,"rows")){rows=one.info().methodDefCount;}
  int fits=4096/rows;if(fits<1||fits>31)throw new AssertionError("many-class fixture capacity");
  File apk=File.createTempFile("dmg-batch-order",".apk");
  try{
   try(var zip=new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))){zip.putNextEntry(new java.util.zip.ZipEntry("classes.dex"));zip.write(large);zip.closeEntry();}
   var limits=new TrustedApkDexSource.Limits(1,8,16<<20,100,64L<<20,32L<<20);
   var rules=new ArrayList<ParallelDexQuery.Rule>();for(int i=0;i<64;++i)rules.add(i%32<fits?rule(""):rule(",\"where\":{\"using_strings\":{\"all\":[\"absent"+i+"\"]}}"));
   var kept=ParallelDexQueryHostTest.scan(apk,limits,rules,true,new AtomicInteger());
   if(kept.size()!=1||!kept.equals(ParallelDexQueryHostTest.scan(apk,limits,rules,false,new AtomicInteger())))throw new AssertionError("caller order not retried");
   // A rule that fails on its own reports its position in the caller's batch.
   rules.set(40,rule(",\"max_work\":1"));
   try{ParallelDexQueryHostTest.scan(apk,limits,rules,true,new AtomicInteger());throw new AssertionError("work limit ignored");}
   catch(MethodBatchQuery.Failure expected){if(expected.status!=4||expected.failureIndex!=8)throw new AssertionError("failure "+expected.status+"/"+expected.failureIndex);}
  }finally{if(!apk.delete())apk.deleteOnExit();}
  System.out.println("PASS caller order retried at the combined row limit and kept failure position");
 }
}
