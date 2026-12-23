// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz

/** Executes bounded v3/v14 metadata graph JSON; see TypedGraphQueryExecution for typed construction. */
public object GraphQueryExecution {
    public fun execute(snapshot: NativeEngine.Snapshot, queryJson: ByteArray): GraphResult = snapshot.queryGraph(queryJson)
    public fun execute(snapshot: NativeEngine.SourceSetSnapshot, queryJson: ByteArray): GraphResult = snapshot.queryGraph(queryJson)
    /** Provisional graph batches; drain to EOS and check the terminal status. */
    public fun startGraphJob(snapshot: NativeEngine.Snapshot, queryJson: ByteArray, batchSize: Int,
                             maxQueuedBatches: Int, deadlineAfterMs: Long): NativeEngine.GraphJob =
        snapshot.startGraphJob(queryJson, batchSize, maxQueuedBatches, deadlineAfterMs)
    public fun startGraphJob(snapshot: NativeEngine.SourceSetSnapshot, queryJson: ByteArray, batchSize: Int,
                             maxQueuedBatches: Int, deadlineAfterMs: Long): NativeEngine.GraphJob =
        snapshot.startGraphJob(queryJson, batchSize, maxQueuedBatches, deadlineAfterMs)
}


