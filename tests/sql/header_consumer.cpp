// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

// This consumer links only the adapter target and sets no include directory.
#include "method_tables.hpp"

int main() {
    std::unique_ptr<dexmeguviz::desktop_sql::SqlSession> session;
    return dexmeguviz::desktop_sql::SqlSession::open(nullptr, session) == 0 ? 1 : 0;
}
