// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz

/** Synchronous static DEX annotation inspection; schedule off the UI thread. */
public object AnnotationExecution {
    public fun inspect(snapshot:NativeEngine.Snapshot,target:Annotations.Target,limits:Annotations.Limits):AnnotationResult = Annotations.collect(snapshot,target,limits)
    public fun inspect(snapshot:NativeEngine.SourceSetSnapshot,sourceIndex:Int,target:Annotations.Target,limits:Annotations.Limits):AnnotationResult = Annotations.collect(snapshot,sourceIndex,target,limits)
}
