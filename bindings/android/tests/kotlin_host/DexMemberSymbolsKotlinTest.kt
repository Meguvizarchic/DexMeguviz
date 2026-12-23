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
 val dex=Files.readAllBytes(Path.of(args[0]))
 NativeEngine.openRawDex(dex,"member").use { s ->
  val f=DexSourceExportExecution.fieldRefAt(s,0); val m=DexSourceExportExecution.methodRefAt(s,2)
  check(DexSourceExportExecution.typeAt(s,f[0],100)=="Lfixture/Annotated;")
  check(DexSourceExportExecution.stringAt(s,f[1],100)=="value")
  check(DexSourceExportExecution.prototypeAt(s,m[2],100)=="(Ljava/lang/String;)V")
 }
 println("PASS Kotlin source member and prototype interfaces")
}
