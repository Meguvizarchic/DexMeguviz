// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package fixture;
public class MemberTarget {
 static { System.setProperty("dexmeguviz.member.fixture.initialized","yes"); }
 public int instanceField;
 public static long staticField;
 private Payload[] payloads;
 public Payload[][] matrix;
 private MemberTarget() { }
 public MemberTarget(int value,Payload[][] values) { }
 public MemberTarget(Payload[] values) { }
}
