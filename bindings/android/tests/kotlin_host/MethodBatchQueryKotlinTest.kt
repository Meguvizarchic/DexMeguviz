// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz
import java.nio.file.Files
import java.nio.file.Path
fun main(args:Array<String>){
 check(args.size==1);val dex=Files.readAllBytes(Path.of(args[0]))
 val q="""{"schema_version":1,"relation":"method_defs","where":{"using_strings":{"all":[{"op":"exact","value":"code-use-q03"}]}}}""".toByteArray(Charsets.UTF_8)
 NativeEngine.openRawDex(dex,"kotlin").use { snapshot ->
  val result=MethodBatchQuery.execute(snapshot,arrayOf(q,q),0,0)
  check(result.size()==2 && result.get(0).queryId==result.get(1).queryId && result.get(0).candidateCount()==1)
 }
 println("PASS method batch Kotlin-to-Java JNI")
}
