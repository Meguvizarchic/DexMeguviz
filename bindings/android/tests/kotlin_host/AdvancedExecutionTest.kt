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

private fun entity(e: AdvancedResult.Entity) = listOf(e.relation, e.sourceIndex, e.localIndex, e.referenceIndex, e.recordOffset, e.definitionOffset, e.accessFlags, e.codeOffset, e.owner, e.name, e.prototype, e.typeDescriptor, e.stringValue)
private fun entity(e: GraphResult.Entity) = listOf(e.relation, e.sourceIndex, e.localIndex, e.referenceIndex, e.recordOffset, e.definitionOffset, e.accessFlags, e.codeOffset, e.owner, e.name, e.prototype, e.typeDescriptor, e.stringValue)
private fun row(r: AdvancedResult.Row) = listOf(entity(r.entity),
    (0 until r.bindingCount()).map { r.binding(it).let { b -> listOf(b.operatorNode, b.label, b.path().toList(), entity(b.entity)) } },
    (0 until r.proofBindingCount()).map { r.proofBinding(it).let { b -> listOf(b.operatorNode, b.label, b.path().toList(), entity(b.entity)) } },
    (0 until r.linkCount()).map { r.link(it).let { l -> listOf(l.nodeId, l.key, l.leftSource, l.leftRelation, l.leftLocal, l.rightSource, l.rightRelation, l.rightLocal) } },
    (0 until r.witnessCount()).map { r.witness(it).let { w -> listOf(w.kind, w.nodeId, w.matched, w.operatorNode, w.sourceIndex, w.relation, w.localIndex) } })
private fun row(r: GraphResult.Row) = listOf(entity(r.entity),
    (0 until r.bindingCount()).map { r.binding(it).let { b -> listOf(b.operatorNode, b.label, b.path().toList(), entity(b.entity)) } },
    (0 until r.proofBindingCount()).map { r.proofBinding(it).let { b -> listOf(b.operatorNode, b.label, b.path().toList(), entity(b.entity)) } },
    (0 until r.linkCount()).map { r.link(it).let { l -> listOf(l.nodeId, l.key, l.leftSource, l.leftRelation, l.leftLocal, l.rightSource, l.rightRelation, l.rightLocal) } },
    (0 until r.witnessCount()).map { r.witness(it).let { w -> listOf(w.kind, w.nodeId, w.matched, w.operatorNode, w.sourceIndex, w.relation, w.localIndex) } })
private fun rows(r: AdvancedResult) = (0 until r.rowCount()).map { row(r.row(it)) }
private fun rejected(status: Int? = null, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull()
    if (status == null) check(failure is IllegalArgumentException || failure is IllegalStateException) { "expected rejection: $failure" }
    else check(failure is NativeEngine.NativeFailure && failure.status == status) { "expected status $status: $failure" }
}

fun main(args: Array<String>) {
    check(args.size == 4)
    val (catalog, child, base, root) = args.map { Files.readAllBytes(Path.of(it)) }
    val capability = ""","required_capabilities":["inherited_fields"]"""
    fun field(role: String) = """{"op":"label","label":"$role","input":{"op":"scan","relation":"field_defs","where":{"name":"$role"}}}"""
    val group = """{"op":"group_by_owner","inputs":[${field("shared")},${field("instanceField")}],"min":2,"max":64,"required_roles":["shared","instanceField"],"role_policy":"distinct"}"""
    fun graph(slots: String?, extra: String) = """{"schema_version":1,"relation":{"op":"semi_join","on":"same_entity","left":{"op":"scan","relation":"class_defs"},"right":$group},"intent":"enumerate","max_results":33${slots?.let { ",\"scope\":{\"slots\":[$it]}" } ?: ""}$extra}"""

    fun members(extra: String) = """{"schema_version":1,"relation":{"op":"semi_join","on":"local_owner","left":{"op":"scan","relation":"field_defs"},"right":{"op":"scan","relation":"class_defs","where":{"descriptor":"Lcatalog/Base;"}}},"intent":"enumerate","max_results":33$extra}"""

    NativeEngine.openRawDexSet(arrayOf(catalog, catalog), arrayOf("base", "split")).use { snapshot ->
        val both = """"base","split""""
        val plain = GraphQueryExecution.execute(snapshot, graph(null, "").toByteArray())
        val result = AdvancedExecution.execute(snapshot, AdvancedQuery(graph(both, capability)))
        check(plain.queryId.startsWith("query:v3:") && result.queryId.startsWith("query:v6:"))
        check(result.hasGraph && result.explicitScope && result.snapshotId == snapshot.info().snapshotId && result.snapshotId == plain.snapshotId)
        check(result.executionStatus == 0 && result.unknownRows == 0L && result.rowCount() == 2)
        // A raw DEX set is not a complete parent scope, so a bounded owner group is
        // confirmed only when the query names its slots.
        val open = AdvancedExecution.execute(snapshot, AdvancedQuery(graph(null, capability)))
        check(plain.rowCount() == 0 && open.rowCount() == 0 && plain.unknownRows == 10L && open.unknownRows == 10L)
        check(plain.coverage == open.coverage && plain.reason == open.reason && open.coverage != result.coverage)
        // The capability changes the query identity, never the rows of a graph
        // without an inherited predicate.
        val plainMembers = GraphQueryExecution.execute(snapshot, members("").toByteArray())
        val advancedMembers = AdvancedExecution.execute(snapshot, AdvancedQuery(members(capability)))
        check(advancedMembers.rowCount() == 4 && advancedMembers.unknownRows == plainMembers.unknownRows)
        check(rows(advancedMembers) == (0 until plainMembers.rowCount()).map { row(plainMembers.row(it)) }) { "graph parity" }
        check((0..1).all { result.row(it).entity.sourceIndex == it && result.row(it).entity.typeDescriptor == "Lcatalog/Base;" })
        val split = AdvancedExecution.execute(snapshot, AdvancedQuery(graph(""""split"""", capability)))
        check(split.rowCount() == 1 && split.row(0).entity.sourceIndex == 1 && split.scopeSourceCount() == 1 && split.scopeSource(0) == 1)
        rejected(3) { AdvancedExecution.execute(snapshot, AdvancedQuery(graph(both, ""))) }
        rejected { AdvancedQuery("\u4e2d") }
        rejected { AdvancedQuery(" ".repeat(65537)) }
        rejected(4) { AdvancedExecution.execute(snapshot, AdvancedQuery(graph(both, "$capability,\"max_work\":1"))) }
    }

    fun inheritedQuery(extra: String) = AdvancedQuery("""{"schema_version":1,"relation":"class_defs","where":{"all":[{"descriptor":"Lfixture/Child;"},{"declares_fields":{"scope":"inherited","where":{"name":"parentOnly"},"min":1,"max":1}}]}$extra$capability}""")
    val inherited = inheritedQuery(""","scope":{"slots":["child","base","root"]}""")
    val closed = NativeEngine.openRawDexSet(arrayOf(child, base, root), arrayOf("child", "base", "root"))
    closed.use { snapshot ->
        val result = AdvancedExecution.execute(snapshot, inherited)
        check(result.rowCount() == 1 && result.unknownRows == 0L && result.row(0).entity.typeDescriptor == "Lfixture/Child;")
        val witnesses = (0 until result.row(0).witnessCount()).mapNotNull { result.row(0).witness(it).takeIf { w -> w.inherited != null } }
        check(witnesses.any { it.sourceIndex == 1L && it.inherited.pathIndex == 1L }) { "ancestor field evidence" }
        AdvancedExecution.startJob(snapshot, inherited, 1, 2, 0).use { job ->
            val streamed = mutableListOf<List<Any?>>()
            while (true) { val poll = job.next(1000); if (poll.kind == 2) break; if (poll.kind == 0) streamed.addAll(rows(poll.batch)) }
            check(job.waitFor(10000).terminal && streamed == rows(result)) { "job parity" }
        }
        val open = AdvancedExecution.execute(snapshot, inheritedQuery(""))
        check(open.rowCount() == 0 && open.unknownRows == 1L && open.reason == 5) { "undeclared scope" }
    }
    rejected { AdvancedExecution.execute(closed, inherited) }
    // A superclass missing from a declared scope must stay unknown rather than absent.
    NativeEngine.openRawDexSet(arrayOf(child, base), arrayOf("child", "base")).use { snapshot ->
        val result = AdvancedExecution.execute(snapshot, inheritedQuery(""","scope":{"slots":["child","base"]}"""))
        check(result.rowCount() == 0 && result.unknownRows == 1L && result.reason == 6) { "missing ancestor" }
    }
    NativeEngine.openRawDex(catalog, "single").use { snapshot ->
        val result = AdvancedExecution.execute(snapshot, AdvancedQuery(graph(""""single"""", capability)))
        check(result.rowCount() == 1 && result.row(0).entity.typeDescriptor == "Lcatalog/Base;")
    }
    println("PASS advanced graph parity, slots, inherited evidence, unknown ancestors, jobs and rejections")
}
