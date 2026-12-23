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
    val dex=Files.readAllBytes(Path.of(args[0]))
    NativeEngine.openRawDex(dex,"named").use { snapshot ->
        val result=MethodParametersExecution.execute(snapshot,2,MethodParametersLimits(maxParameters=4))
        check(result.debugState==MethodParametersResult.DEBUG_PRESENT&&result.parameterCount()==2)
        check(result.parameter(0).name=="\u96ea"&&result.parameter(1).typeDescriptor=="J")
    }
    try{MethodParametersLimits(maxParameters=0);error("invalid limits accepted")}catch(_:IllegalArgumentException){}
    println("PASS Kotlin method parameters typed facade")
}
