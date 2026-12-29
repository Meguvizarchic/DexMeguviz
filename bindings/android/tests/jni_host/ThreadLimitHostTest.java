// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

import io.github.jichuo1.dexmeguviz.ApkFdLimits;
import io.github.jichuo1.dexmeguviz.MethodBatchQuery;
import io.github.jichuo1.dexmeguviz.NativeEngine;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Paths;

/** The thread limit of ApkFdLimits reaches the native opener and never changes what is returned. */
public final class ThreadLimitHostTest {
    private static final long MIB = 1L << 20;
    private static void check(boolean ok, String message) { if (!ok) throw new AssertionError(message); }
    private static ApkFdLimits limits(int threads) {
        return new ApkFdLimits(128 * MIB, 64 * MIB, 64 * MIB, 128 * MIB, 32 * MIB, 64 * MIB, 1000, 16 * MIB, 8 * MIB, threads);
    }
    private static String read(Path apk, ApkFdLimits limits) throws Exception {
        Method open = null;
        for (Method m : NativeEngine.class.getDeclaredMethods()) if (m.getName().equals("openApkPaths")) open = m;
        check(open != null, "openApkPaths");
        open.setAccessible(true);
        byte[][] paths = {apk.toAbsolutePath().toString().getBytes(StandardCharsets.UTF_8)};
        try (NativeEngine.SourceSetSnapshot snapshot = (NativeEngine.SourceSetSnapshot) open.invoke(null, paths, new String[]{"base"}, new boolean[]{false}, null, limits)) {
            byte[] all = "{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":true}".getBytes(StandardCharsets.UTF_8);
            byte[] strings = "{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":{\"using_strings\":{\"any\":[{\"op\":\"contains\",\"value\":\"a\"}]}}}".getBytes(StandardCharsets.UTF_8);
            MethodBatchQuery.Result result = MethodBatchQuery.execute(snapshot, new byte[][]{all, strings}, MIB, 1_000_000L);
            StringBuilder out = new StringBuilder();
            for (int i = 0; i < result.size(); i++) {
                NativeEngine.QueryResult rule = result.get(i);
                out.append(rule.queryId).append(' ').append(rule.snapshotId).append(' ').append(rule.executionStatus).append(' ').append(rule.coverage);
                for (int j = 0; j < rule.candidateCount(); j++) out.append(' ').append(rule.candidate(j).sourceIndex).append(':').append(rule.candidate(j).methodIndex);
                out.append('\n');
            }
            check(result.get(0).candidateCount() > 1, "fixture has methods in several DEX files");
            return out.toString();
        } catch (InvocationTargetException failure) {
            if (failure.getCause() instanceof Exception) throw (Exception) failure.getCause();
            throw failure;
        }
    }
    public static void main(String[] args) throws Exception {
        ApkFdLimits old = new ApkFdLimits(128 * MIB, 64 * MIB, 64 * MIB, 128 * MIB, 32 * MIB, 64 * MIB, 1000, 16 * MIB, 8 * MIB);
        check(old.maxThreads == 0, "the existing constructor stays automatic");
        String expected = read(Paths.get(args[0]), old);
        for (int threads = 0; threads <= 4; threads++) check(read(Paths.get(args[0]), limits(threads)).equals(expected), "results with threads=" + threads);
        for (int threads : new int[]{-1, 5, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            try { limits(threads); } catch (IllegalArgumentException refused) { continue; }
            throw new AssertionError("accepted threads=" + threads);
        }
        System.out.println("PASS thread limit 0..4 gives the same results and other values are refused");
    }
}
