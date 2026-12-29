// Copyright (c) 2026 jichuo1
// SPDX-License-Identifier: LicenseRef-AGPLNC-3.0-Strict
//
// Licensed under the AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict).
// Access, use, training, evaluation, or feeding of this work by or into
// Anthropic, PBC or any Claude model/service is strictly prohibited under
// Part I of LICENSE. Part I controls absolutely over Part II.

#include "dexmeguviz/fast_query_v1.h"
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#ifdef _MSC_VER
#include <crtdbg.h>
#include <cstdlib>
#endif

#define CHECK(condition) do { if (!(condition)) throw std::runtime_error("line " + std::to_string(__LINE__) + ": " #condition); } while (0)

using Bytes = std::vector<uint8_t>;
struct PlansDeleter { void operator()(dmg_fast_plans_v1* p) const { dmg_fast_plans_release_v1(p); } };
struct ResultsDeleter { void operator()(dmg_fast_results_v1* p) const { dmg_fast_results_release_v1(p); } };
using Plans = std::unique_ptr<dmg_fast_plans_v1, PlansDeleter>;
using Results = std::unique_ptr<dmg_fast_results_v1, ResultsDeleter>;

// Table positions in method-uses.dex: `uses` is method 3 and calls `sink`, method 4.
constexpr size_t proto_return = 180, uses_name = 224, sink_owner = 228, sink_proto = 230, sink_name = 232, class_type = 236;

static std::string method_query(std::string_view where) {
    return "{\"schema_version\":1,\"relation\":\"method_defs\",\"where\":" + std::string(where) + ",\"intent\":\"enumerate\",\"max_results\":16}";
}
static Plans compile(const std::string& json, bool capture) {
    const dmg_fast_rule_v1 rule{reinterpret_cast<const uint8_t*>(json.data()), json.size(), capture ? 1u : 0u};
    dmg_fast_plans_v1* plans = nullptr;
    uint32_t failure = 0;
    dmg_error error{};
    const auto status = dmg_fast_compile_v1(&rule, 1, &plans, &failure, &error);
    if (status != DMG_OK) throw std::runtime_error("compile " + std::to_string(status) + ": " + error.message + " " + json);
    return Plans(plans);
}
static dmg_fast_limits_v1 limits() {
    dmg_fast_limits_v1 value{};
    value.struct_size = sizeof(value);
    value.abi_version = DMG_ABI_VERSION;
    value.max_dex_bytes = 1 << 20;
    value.max_total_rows = 64;
    value.max_total_calls = 64;
    value.max_output_utf16_units = 4096;
    value.max_code_units = 4096;
    value.max_instructions = 4096;
    value.caller_asserts_valid_sorted_dex = 1;
    return value;
}
static dmg_status scan(const Plans& plans, const Bytes& dex, Results& out, const dmg_fast_limits_v1& bounds = limits()) {
    dmg_fast_results_v1* raw = nullptr;
    uint32_t failure = 0;
    dmg_error error{};
    const auto status = dmg_fast_scan_v1(plans.get(), dex.data(), dex.size(), &bounds, &raw, &failure, &error);
    out.reset(raw);
    CHECK((status == DMG_OK) == (raw != nullptr));
    return status;
}
static dmg_fast_rule_info_v1 info(const Results& results) {
    dmg_fast_rule_info_v1 value{};
    CHECK(dmg_fast_rule_info_get_v1(results.get(), 0, &value) == DMG_OK);
    return value;
}
static Bytes put(Bytes dex, size_t at, uint32_t value, size_t width) {
    for (size_t i = 0; i < width; ++i) dex.at(at + i) = static_cast<uint8_t>(value >> (8 * i));
    return dex;
}
static std::u16string text(const uint16_t* data, uint32_t size) { return {data, data + size}; }

constexpr std::string_view by_owner = R"({"owner":"Lfacts/Example;"})";
constexpr std::string_view by_name = R"({"owner":"Lfacts/Example;","name":"uses"})";

static void baseline(const Bytes& dex) {
    Results results;
    CHECK(scan(compile(method_query(by_name), true), dex, results) == DMG_OK);
    const auto rule = info(results);
    CHECK(rule.execution_status == DMG_OK && rule.candidates_count == 1 && rule.unknown_rows == 0);
    dmg_fast_method_v1 method{};
    CHECK(dmg_fast_method_get_v1(results.get(), 0, 0, &method) == DMG_OK);
    CHECK(method.method_ref == 3 && method.call_count == 1 && text(method.name, method.name_length) == u"uses");
    dmg_fast_call_v1 call{};
    CHECK(dmg_fast_call_get_v1(results.get(), 0, 0, 0, &call) == DMG_OK);
    CHECK(call.target_ref == 4 && text(call.owner, call.owner_length) == u"Ljava/lang/Object;" && text(call.name, call.name_length) == u"sink");
    CHECK(dmg_fast_method_get_v1(results.get(), 0, 1, &method) != DMG_OK);
    CHECK(dmg_fast_call_get_v1(results.get(), 0, 0, 1, &call) != DMG_OK);
}

// The caller's assertion about the input is not trusted for memory safety: an
// index that reaches result text must be rejected instead of being dereferenced.
static void corrupt_result_indices(const Bytes& dex) {
    Results results;
    const auto rows = compile(method_query(by_owner), false);
    CHECK(scan(rows, put(dex, uses_name, 0x00ffffff, 4), results) == DMG_CORRUPT_INPUT);
    CHECK(scan(rows, put(dex, uses_name, 12, 4), results) == DMG_CORRUPT_INPUT);
    const auto calls = compile(method_query(by_name), true);
    CHECK(scan(calls, put(dex, sink_owner, 4, 2), results) == DMG_CORRUPT_INPUT);
    CHECK(scan(calls, put(dex, sink_owner, 0xffff, 2), results) == DMG_CORRUPT_INPUT);
    CHECK(scan(calls, put(dex, sink_proto, 1, 2), results) == DMG_CORRUPT_INPUT);
    CHECK(scan(calls, put(dex, sink_proto, 0xffff, 2), results) == DMG_CORRUPT_INPUT);
    CHECK(scan(calls, put(dex, sink_name, 0xffffffff, 4), results) == DMG_CORRUPT_INPUT);
}

// A literal absent from the DEX must never equal an all-ones 32-bit index. Method
// owners are 16-bit and are covered here only for the declared status.
static void absent_literals(const Bytes& dex) {
    const auto none = [](std::string_view where, const Bytes& input) {
        Results results;
        CHECK(scan(compile(method_query(where), false), input, results) == DMG_OK);
        CHECK(info(results).execution_status == DMG_OK && info(results).candidates_count == 0);
    };
    none(R"({"owner":"Lfacts/Example;","name":"absent"})", put(dex, uses_name, 0xffffffff, 4));
    none(R"({"owner":"Labsent;"})", put(dex, class_type, 0xffffffff, 4));
    none(R"({"owner":"Lfacts/Example;","invokes":{"all":[{"name":"absent"}]}})", put(dex, sink_name, 0xffffffff, 4));
    none(R"({"owner":"Lfacts/Example;","invokes":{"all":[{"name":"sink","return_type":"Labsent;"}]}})", put(dex, proto_return, 0xffffffff, 4));
    none(R"({"owner":"Lfacts/Example;","invokes":{"all":[{"owner":"Labsent;"}]}})", put(dex, sink_owner, 0xffff, 2));
}

static void budgets(const Bytes& dex) {
    Results results;
    const auto plans = compile(method_query(by_owner), true);
    auto bounds = limits();
    bounds.max_total_rows = 1;
    CHECK(scan(plans, dex, results, bounds) == DMG_BUDGET_EXCEEDED);
    bounds = limits();
    bounds.max_output_utf16_units = 1;
    CHECK(scan(plans, dex, results, bounds) == DMG_BUDGET_EXCEEDED);
    bounds = limits();
    bounds.max_dex_bytes = dex.size() - 1;
    CHECK(scan(plans, dex, results, bounds) == DMG_BUDGET_EXCEEDED);
    // The per-method instruction bound also applies to bodies the on-demand scan accepts.
    const auto body = compile(method_query(by_name), true);
    uint32_t needed = 1;
    for (;; ++needed) {
        bounds = limits();
        bounds.max_instructions = needed;
        CHECK(needed < 64 && scan(body, dex, results, bounds) == DMG_OK);
        if (info(results).execution_status == DMG_OK) break;
        CHECK(info(results).execution_status == DMG_BUDGET_EXCEEDED && info(results).candidates_count == 0);
    }
    CHECK(needed > 1 && info(results).candidates_count == 1);
    bounds = limits();
    bounds.caller_asserts_valid_sorted_dex = 0;
    CHECK(scan(plans, dex, results, bounds) == DMG_INVALID_ARGUMENT);
}

// Every truncation and a fixed set of single-byte changes must end in a declared
// status. Exact-size heap input lets the address sanitizer see any overread.
static size_t sweep(const Bytes& dex) {
    std::vector<Plans> plans;
    plans.push_back(compile(method_query(by_owner), true));
    plans.push_back(compile(method_query(R"({"name":"absent"})"), true));
    plans.push_back(compile(method_query(R"({"using_strings":{"all":["used-string"]},"invokes":{"all":[{"name":"sink"}]}})"), true));
    size_t cases = 0;
    const auto run = [&](const Bytes& input) {
        for (const auto& plan : plans) {
            Results results;
            const auto status = scan(plan, input, results);
            CHECK(status == DMG_OK || status == DMG_CORRUPT_INPUT || status == DMG_UNSUPPORTED || status == DMG_BUDGET_EXCEEDED);
            ++cases;
        }
    };
    for (size_t size = 0; size < dex.size(); ++size) {
        Bytes cut(dex.begin(), dex.begin() + static_cast<std::ptrdiff_t>(size));
        if (size >= 36) cut = put(std::move(cut), 32, static_cast<uint32_t>(size), 4);
        cut.shrink_to_fit();
        run(cut);
    }
    for (size_t at = 0; at < dex.size(); ++at) {
        const uint8_t old = dex[at];
        for (const uint8_t value : {uint8_t(0), uint8_t(0x7f), uint8_t(0xff), uint8_t(old + 1), uint8_t(old ^ 0x80)})
            if (value != old) run(put(dex, at, value, 1));
    }
    return cases;
}

int main(int argc, char** argv) try {
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    for (const int kind : {_CRT_WARN, _CRT_ERROR, _CRT_ASSERT}) {
        _CrtSetReportMode(kind, _CRTDBG_MODE_FILE);
        _CrtSetReportFile(kind, _CRTDBG_FILE_STDERR);
    }
#endif
    CHECK(argc >= 2);
    std::ifstream file(argv[1], std::ios::binary);
    const Bytes dex((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    CHECK(dex.size() == 608);
    const std::string_view only = argc > 2 ? argv[2] : "";
    const auto selected = [&](std::string_view name) { return only.empty() || only == name; };
    size_t cases = 0;
    if (selected("baseline")) baseline(dex);
    if (selected("indices")) corrupt_result_indices(dex);
    if (selected("absent")) absent_literals(dex);
    if (selected("budgets")) budgets(dex);
    if (selected("sweep")) cases = sweep(dex);
    std::cout << "PASS fast query boundaries, sweep=" << cases << '\n';
    return 0;
} catch (const std::exception& error) {
    std::cerr << "FAIL " << error.what() << '\n';
    return 1;
}
