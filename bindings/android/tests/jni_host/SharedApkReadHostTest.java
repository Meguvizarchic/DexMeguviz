// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

import io.github.jichuo1.dexmeguviz.TrustedApkDexSource;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** ZipFile objects of one file share a name decoder; concurrent reads of the same APK must not disturb each other. */
public final class SharedApkReadHostTest {
    private static List<Integer> read(List<TrustedApkDexSource.Input> inputs) throws Exception {
        var limits = new TrustedApkDexSource.Limits(4, 8, 1 << 20, 100, 8L << 20, 4L << 20);
        var set = new TrustedApkDexSource.SourceSetLimits(limits, 16, 128, 1L << 30, 1L << 30);
        List<Integer> hashes = new ArrayList<>();
        for (var source : TrustedApkDexSource.mapAll(inputs, TrustedApkDexSource.Policy.TRUSTED_IMMUTABLE_APK, set,
                (entry, dex) -> 31 * entry.name.hashCode() + Arrays.hashCode(dex)).ordered) hashes.add(source.value);
        return hashes;
    }
    public static void main(String[] args) throws Exception {
        List<TrustedApkDexSource.Input> inputs = new ArrayList<>();
        List<Integer> expected = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            inputs.add(new TrustedApkDexSource.Input(new File(args[0]), "slot" + i, false));
            expected.addAll(read(List.of(inputs.get(i))));
        }
        if (expected.size() < 32) throw new AssertionError("fixture has several DEX files");
        ExecutorService callers = Executors.newFixedThreadPool(4);
        try {
            List<Future<?>> calls = new ArrayList<>();
            for (int c = 0; c < 4; c++) calls.add(callers.submit(() -> {
                for (int i = 0; i < 300; i++) if (!read(inputs).equals(expected)) throw new AssertionError("DEX contents or order");
                return null;
            }));
            for (Future<?> call : calls) call.get();
        } finally {
            callers.shutdownNow();
        }
        System.out.println("PASS concurrent readers of one APK");
    }
}
