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
fun main(args:Array<String>) {
 val bytes=Files.readAllBytes(Path.of(args[0]));val q="""{"schema_version":1,"relation":{"op":"scan","relation":"invoke_sites"}}""".toByteArray()
 NativeEngine.openRawDex(bytes,"kotlin").use { s -> UseGraphQueryExecution.startJob(s,q,1,4,0).use { j ->
  var n=0;while(true){val p=j.next(1000);if(p.kind==2)break;if(p.kind==0){check(p.batch.coverage==1);n+=p.batch.rowCount()}}
  check(n==2&&j.waitFor(10000).terminal)
 }}
 println("PASS Kotlin use-graph Job facade")
}
