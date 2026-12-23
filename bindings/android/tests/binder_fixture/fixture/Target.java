// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

package fixture;
public final class Target extends Base {
 static { System.setProperty("dexmeguviz.binder.fixture.initialized", "yes"); }
 public String adapt() { return "not invoked"; }
 public int combine(int value, String[][] text, long[] nums) { return value; }
 public void combine(String value) { }
 public Payload identity(Payload value) { return value; }
 public Payload[][] arrays(Payload[] one, Payload[][] two) { return two; }
 private String hidden(int x) { return "not invoked"; }
}
