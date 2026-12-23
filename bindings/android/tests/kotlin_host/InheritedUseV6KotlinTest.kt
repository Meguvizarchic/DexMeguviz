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
    val child=Files.readAllBytes(Path.of(args[0]));val parent=Files.readAllBytes(Path.of(args[1]))
    val query=AdvancedQuery(String(InheritedUseV6Test.query("\"scope\":{\"slots\":[\"a\",\"b\",\"root\"]},"),Charsets.UTF_8))
    NativeEngine.openRawDexSet(arrayOf(child,child,parent),arrayOf("a","b","root")).use { snapshot ->
        val result=InheritedUseGraphExecution.execute(snapshot,query)
        check(result.queryId.startsWith("query:v6:") && result.rowCount()>0)
        InheritedUseGraphExecution.startJob(snapshot,query,2,4,0).use { job ->
            var count=0
            while(true) {val poll=job.next(1000);if(poll.kind==2)break;if(poll.kind==0)count+=poll.batch.rowCount()}
            check(job.waitFor(10000).terminal && count==result.rowCount())
        }
    }
    println("PASS Kotlin inherited use graph")
}
