// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package io.github.jichuo1.dexmeguviz;
public final class FdHarness {
 private FdHarness(){}
 public static native int open(String path);
 public static native long seek(int fd,long offset);
 public static native long position(int fd);
 public static native int close(int fd);
 public static native int handleCount();
}
