// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz.bench;
import android.os.Debug;
import android.os.SystemClock;
/** Android reader for the current process only. No permissions or cross-process access. */
public final class AndroidTaskProbe {
    private AndroidTaskProbe(){}
    public static TaskProbe create(int maxSamples){
        final Debug.MemoryInfo info=new Debug.MemoryInfo();
        return new TaskProbe(SystemClock::elapsedRealtimeNanos,()->{
            Debug.getMemoryInfo(info);int kb=info.getTotalPss();
            if(kb<=0)throw new IllegalStateException("PSS unavailable");
            return Math.multiplyExact((long)kb,1024L);
        },maxSamples);
    }
}
