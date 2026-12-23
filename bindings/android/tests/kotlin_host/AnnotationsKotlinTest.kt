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
 val dex=Files.readAllBytes(Path.of(args[0]));val limits=Annotations.Limits(256,1000000,100000,0)
 NativeEngine.openRawDex(dex,"one").use { snapshot ->
  val result=AnnotationExecution.inspect(snapshot,Annotations.Target.classType(2),limits)
  check(result.itemCount()==2 && result.item(0).element(2).valueKind==0x1dL && result.item(0).element(2).encodedValue().size>1)
 }
 NativeEngine.openRawDexSet(arrayOf(dex,dex),arrayOf("a","b")).use { snapshot ->
  val result=AnnotationExecution.inspect(snapshot,1,Annotations.Target.parameter(2,0),limits)
  check(result.sourceIndex==1L && result.itemCount()==1)
 }
 println("PASS Kotlin annotation target and both snapshot overloads")
}
