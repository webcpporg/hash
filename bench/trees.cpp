// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Run without arguments for the portable correctness test. --measure repeats
// each operation in release builds and writes CSV, including individual samples.
// The caller provides every allocation before the measured window.
#include <webcpp/hash/config.hpp>

#include "../example/hex.hpp"
#include "../example/trees_mls.hpp"
#include "../example/trees_mssmt.hpp"
#include "../example/trees_profiles.hpp"
#include "../test/support/utreexo.hpp"

#include <webcpp/hash/trees/fold.hpp>
#include <webcpp/hash/trees/forest.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/policies.hpp>
#include <webcpp/hash/trees/proof.hpp>
#include <webcpp/hash/trees/sparse.hpp>

#ifndef __wasi__
// WASI's libc counters require linker options reserved for allocation tests.
#include "../test/support/counting.hpp"
#endif

#include <boost/endian/conversion.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace ht = webcpp::hash::trees;
using digest = example::hash_bytes;

#ifdef WEBCPP_TARGET_WASIP2
constexpr std::string_view target = "wasip2";
#elifdef WEBCPP_TARGET_WASIP3
constexpr std::string_view target = "wasip3";
#elifdef WEBCPP_TARGET_EMSCRIPTEN
constexpr std::string_view target = "emscripten";
#else
constexpr std::string_view target = "native";
#endif

#ifdef __clang__
constexpr std::string_view compiler = "Clang";
#elifdef __GNUC__
constexpr std::string_view compiler = "GCC";
#elifdef _MSC_VER
constexpr std::string_view compiler = "MSVC";
#else
constexpr std::string_view compiler = "unknown";
#endif

// Keep the measurements in temporal order as well as their order statistics.
struct samples {
    std::array<std::int64_t, 21> ns{};
    std::size_t count{};
};

struct measurement {
    std::string_view protocol;
    std::string_view algorithm;
    std::size_t leaves;
    std::size_t nodes;
    std::size_t height;
    std::size_t bytes;
    std::size_t workspace;
    std::size_t storage;
    std::size_t proof;
    std::size_t hashes;
};

void report(measurement const& row, samples const& times) {
    auto sorted = times.ns;
    std::ranges::sort(std::span(sorted).first(times.count));
    auto const median = sorted[times.count / 2];
    std::cout << row.protocol << ',' << row.algorithm << ",Hash2," << target << ',' << compiler
              << ',';
#ifdef __VERSION__
    std::cout << '"' << __VERSION__ << '"';
#elifdef _MSC_FULL_VER
    std::cout << _MSC_FULL_VER;
#endif
    std::cout << ",speed," << row.leaves << ',' << row.nodes << ',' << row.height << ','
              << row.bytes << ',' << times.count << ',' << median << ',';
    if (times.count == 21) {
        std::cout << sorted[19];
    }
    std::cout << ',';
    auto const seconds = static_cast<double>(median) / 1e9;
    if (row.algorithm == "reference" || row.algorithm == "compute_root" ||
        row.algorithm == "frontier" || row.algorithm == "materialize" ||
        row.algorithm == "reduce") {
        std::cout << static_cast<double>(median) / static_cast<double>(row.leaves) << ',';
        if (median > 0) {
            std::cout << static_cast<double>(row.leaves) / seconds;
        }
    } else {
        std::cout << ',';
    }
    std::cout << ',';
    if (row.bytes != 0 && median > 0) {
        auto const per_second = static_cast<double>(row.bytes) / seconds;
        std::cout << per_second << ',' << per_second / 1048576 << ',' << per_second / 125000;
    } else {
        std::cout << ",,";
    }
    std::cout << ',' << row.hashes << ',';
    if (row.algorithm == "hot_cache") {
        std::cout << "1,0,";
    } else {
        std::cout << ",,";
    }
#ifdef __wasi__
    std::cout << ",,";
#else
    std::cout << "0,0,";
#endif
    std::cout << row.workspace << ',' << row.storage << ',' << row.proof << ",,";
    for (std::size_t i = 0; i < times.count; ++i) {
        std::cout << (i == 0 ? "" : " ") << times.ns[i];
    }
    std::cout << '\n';
}

auto const ready = [] { return true; };

template <class Setup, class Run>
bool bench(std::string_view protocol, std::string_view algorithm, bool full, std::size_t leaves,
           std::size_t nodes, std::size_t height, std::size_t bytes, std::size_t workspace,
           std::size_t storage, std::size_t proof, std::size_t hashes, Setup prepare, Run run) {
    // Every measurement first checks the result. Keep comparing the results
    // during sampling, including a warmup that is never timed.
    if (!prepare() || !run()) {
        std::cerr << "Incorrect result for " << protocol << ' ' << algorithm << ' ' << leaves
                  << '\n';
        return false;
    }
    if (!full) {
        return true;
    }
    if (!prepare() || !run()) {
        return false;
    }
    using clock_type = std::chrono::steady_clock;
    samples times{};
    times.count = leaves > 10000 ? 5 : times.ns.size();
    for (std::size_t i = 0; i < times.count; ++i) {
        if (!prepare()) {
            return false;
        }
#ifndef __wasi__
        auto const before = webcpp::test::allocations();
#endif
        auto const start = clock_type::now();
        auto const success = run();
        auto const stop = clock_type::now();
#ifndef __wasi__
        if (webcpp::test::allocations() != before) {
            std::cerr << "Allocation in " << algorithm << '\n';
            return false;
        }
#endif
        if (!success) {
            return false;
        }
        times.ns[i] = std::chrono::duration_cast<std::chrono::nanoseconds>(stop - start).count();
    }
    report(
        {
            .protocol = protocol,
            .algorithm = algorithm,
            .leaves = leaves,
            .nodes = nodes,
            .height = height,
            .bytes = bytes,
            .workspace = workspace,
            .storage = storage,
            .proof = proof,
            .hashes = hashes,
        },
        times);
    return true;
}

digest input_digest(std::size_t index) {
    digest bytes{};
    boost::endian::store_little_u64(bytes.data(), index + 1);
    return bytes;
}

// The baseline repeatedly overwrites the left half of the current row.
// All three construction paths generate the same digests inside the loop.
boost::system::result<digest> reference(std::span<digest> values, example::torrent const& policy) {
    for (std::size_t i = 0; i < values.size(); ++i) {
        values[i] = input_digest(i);
    }
    for (std::size_t height = 1; values.size() > 1; ++height) {
        for (std::size_t i = 0; i < values.size(); i += 2) {
            ht::position const parent{.height = height, .offset = i / 2};
            auto const pair = i + 1 < values.size()
                                  ? example::torrent::parent(parent, values[i], values[i + 1])
                                  : policy.unpaired(parent, values[i]);
            if (!pair) {
                return pair.error();
            }
            values[i / 2] = *pair;
        }
        values = values.first((values.size() + 1) / 2);
    }
    return values.front();
}

struct shape {
    std::size_t leaves;
    std::size_t height{};
    std::size_t nodes{};
    std::size_t hashes{};

    explicit shape(std::size_t count) : leaves(count), nodes(count) {
        while (count > 1) {
            // An unpaired node also builds the chain of empty siblings.
            if (count % 2 != 0) {
                hashes += height;
            }
            count = (count + 1) / 2;
            ++height;
            nodes += count;
            hashes += count;
        }
    }
};

bool construction(std::size_t count, bool full, digest& root) {
    shape const info(count);
    example::torrent policy;
    auto const inputs =
        std::views::iota(std::size_t{}, count) | std::views::transform(input_digest);
    {
        std::vector<digest> row(count);
        auto const expected = reference(row, policy);
        if (!expected) {
            return false;
        }
        root = *expected;
        if (!bench("BEP52", "reference", full, count, info.nodes, info.height, 32 * count,
                   sizeof(digest) * count, 0, 0, info.hashes, ready,
                   [&] { return reference(row, policy) == root; })) {
            return false;
        }
    }
    ht::basic_frontier<digest, 21> work;
    if (!bench("BEP52", "compute_root", full, count, info.nodes, info.height, 32 * count,
               sizeof(work), 0, 0, info.hashes, ready,
               [&] { return ht::compute_root(inputs, policy, work) == root; })) {
        return false;
    }
    return bench("BEP52", "frontier", full, count, info.nodes, info.height, 32 * count,
                 sizeof(work), 0, 0, info.hashes, ready, [&] {
                     work.clear();
                     for (auto const& leaf : inputs) {
                         if (!work.append(leaf, policy)) {
                             return false;
                         }
                     }
                     return work.root(policy) == root;
                 });
}

using slot = ht::node_slot<digest>;
using dense = ht::basic_hash_tree<digest, std::span<slot>>;

bool proofs(dense const& tree, digest const& root, shape const& info, bool full) {
    example::torrent policy;
    auto const count = info.leaves;
    auto const storage = tree.capacity() * sizeof(slot);
    ht::basic_proof<digest, 42> single;
    ht::basic_proof<digest, 42> multiple;
    auto const make_single = [&] {
        return ht::make_inclusion_proof(tree.view(), 0, single).has_value();
    };
    std::array const targets{std::size_t{}, count - 1};
    std::array const leaves{input_digest(0), input_digest(count - 1)};
    auto const make_multiple = [&] {
        return ht::make_multiproof(tree.view(), targets, multiple).has_value();
    };
    if (!make_single() || !make_multiple()) {
        return false;
    }
    auto const expected_single = single;
    auto const expected_multiple = multiple;
    auto const single_bytes = sizeof(ht::proof_node<digest>) * single.size();
    auto const multi_bytes = sizeof(ht::proof_node<digest>) * multiple.size();
    // reduce_subtree reserves a left child slot for each possible height.
    using left_slots = std::array<std::optional<digest>, std::numeric_limits<std::size_t>::digits>;
    auto const shared = (2 * info.height) - 1 + (info.hashes - (info.nodes - count));
    return bench("BEP52", "make_inclusion", full, count, info.nodes, info.height, 0, sizeof(single),
                 storage, single_bytes, 0, ready,
                 [&] { return make_single() && std::ranges::equal(single, expected_single); }) &&
           bench("BEP52", "verify_inclusion", full, count, info.nodes, info.height,
                 32 + single_bytes, 0, 0, single_bytes, info.height, ready,
                 [&] {
                     return ht::verify_inclusion(root, leaves[0], 0, count, single, policy) == true;
                 }) &&
           bench("BEP52", "make_multi", full, count, info.nodes, info.height, 0, sizeof(multiple),
                 storage, multi_bytes, 0, ready,
                 [&] {
                     return make_multiple() && std::ranges::equal(multiple, expected_multiple);
                 }) &&
           bench("BEP52", "verify_multi", full, count, info.nodes, info.height, 64 + multi_bytes,
                 sizeof(left_slots), 0, multi_bytes, shared, ready, [&] {
                     return ht::verify_multiproof(root, targets, leaves, count, multiple, policy) ==
                            true;
                 });
}

bool populate(dense& tree, std::size_t count) {
    tree.clear();
    for (std::size_t i = 0; i < count; ++i) {
        if (!tree.replace({.height = 0, .offset = i}, input_digest(i))) {
            return false;
        }
    }
    return true;
}

bool materialized(std::size_t count, digest const& root, bool full) {
    shape const info(count);
    example::torrent policy;
    auto const capacity = std::bit_ceil(count);
    std::vector<slot> nodes((2 * capacity) - 1);
    dense tree(capacity, nodes, ht::layout::breadth_first, count);
    auto const storage = nodes.size() * sizeof(slot);
    auto const set_leaves = [&] { return populate(tree, count); };
    auto const recalc = [&] { return ht::recompute_dirty(tree, policy) == root; };
    auto const measure = [&](std::string_view name, std::size_t bytes, std::size_t hashes,
                             auto setup, auto run) {
        return bench("BEP52", name, full, count, info.nodes, info.height, bytes, 0, storage, 0,
                     hashes, setup, run);
    };
    if (!measure("materialize", count * 32, info.hashes, ready,
                 [&] { return set_leaves() && recalc(); }) ||
        !measure("cold_cache", count * 32, info.hashes, set_leaves, recalc) ||
        !measure("hot_cache", 0, 0, ready, recalc) ||
        !measure("lookup", 0, 0, ready, [&] { return tree.root() == root; })) {
        return false;
    }
    if (count == 1) {
        return true;
    }
    if (!proofs(tree, root, info, full)) {
        return false;
    }
    // Alternate real edits and untimed restorations. Derive the new roots
    // independently using a full reduction outside the measurement.
    auto const update = [&](std::string_view name, std::size_t other, std::size_t hashes) {
        auto const inputs =
            std::views::iota(std::size_t{}, count) | std::views::transform([&](std::size_t i) {
                return input_digest(i == 0 || i == other ? count + i : i);
            });
        ht::basic_frontier<digest, 21> work;
        auto const updated = ht::compute_root(inputs, policy, work);
        if (!updated || *updated == root) {
            return false;
        }
        auto const reset = [&] {
            return tree.replace({.height = 0, .offset = 0}, input_digest(0)) &&
                   (other == 0 ||
                    tree.replace({.height = 0, .offset = other}, input_digest(other))) &&
                   recalc();
        };
        return measure(name, other == 0 ? 32 : 64, hashes, reset,
                       [&] {
                           return tree.replace({.height = 0, .offset = 0}, input_digest(count)) &&
                                  (other == 0 || tree.replace({.height = 0, .offset = other},
                                                              input_digest(count + other))) &&
                                  ht::recompute_dirty(tree, policy) == updated;
                       }) &&
               reset();
    };
    auto const dispersed = (2 * info.height) - 1 + (info.hashes - (info.nodes - count));
    if (!update("one_leaf", 0, info.height) || !update("adjacent", 1, info.height) ||
        !update("dispersed", count - 1, dispersed)) {
        return false;
    }
    auto copy = nodes;
    dense peer(capacity, copy, ht::layout::breadth_first, count);
    auto const compare = [&](std::string_view name, std::optional<ht::position> expected) {
        return bench("BEP52", name, full, count, info.nodes, info.height, 0, 0, 2 * storage, 0, 0,
                     ready, [&] {
                         auto const result = ht::find_first_difference(tree.view(), peer.view());
                         return result && *result == expected;
                     });
    };
    ht::position const last{.height = 0, .offset = count - 1};
    return compare("equal", {}) && peer.replace(last, input_digest(count)) &&
           ht::recompute_dirty(peer, policy) && compare("different", last);
}

bool hashes(bool full) {
    std::vector<std::uint8_t> block(16384);
    auto const leaf = [&] { return ht::hash_pieces<example::tag_type, 32>({block}); };
    auto const pair = [] { return example::torrent::parent({}, digest{}, digest{}); };
    auto const first = leaf();
    auto const second = pair();
    if (!first || !second ||
        example::hex(*first) !=
            "4fe7b59af6de3b665b67788cc2f99892ab827efae3a467342b3bb4e3bc8e5bfe" ||
        example::hex(*second) !=
            "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b") {
        return false;
    }
    return bench("BEP52", "block", full, 1, 1, 0, block.size(), 0, 0, 0, 1, ready,
                 [&] { return leaf() == first; }) &&
           bench("BEP52", "pair", full, 2, 3, 1, 64, 0, 0, 0, 1, ready,
                 [&] { return pair() == second; });
}

bool sparse(bool full) {
    namespace msm = example::mssmt;

    struct buffers {
        msm::empties empty{};
        msm::proof path{};
        msm::proof saved{};
        msm::wire bytes{};
        std::array<ht::sparse_node<msm::commitment>, 513> arena{};
    };

    auto const mem = std::make_unique<buffers>();
    if (!msm::initialize(mem->empty)) {
        return false;
    }
    msm::policy const policy{.branch_version = msm::version::v1, .empty_table = mem->empty};
    ht::basic_sparse_tree tree{policy, std::span(mem->arena)};
    auto const left = msm::leaf(example::bytes("left"), 3);
    auto const right = msm::leaf(example::bytes("right"), 5);
    msm::key const a{};
    msm::key const b{1};
    auto& path = mem->path;
    if (!left || !right) {
        return false;
    }
    auto const singleton = tree.replace(a, *left, path);
    auto const root = tree.replace(b, *right, path);
    if (!singleton || !root || root->total_sum != 8 ||
        example::hex(root->hash_value) !=
            "c7901fd145288ed984460ce100ce23dfea0c00435f01e836b8b2766f964c9a6f" ||
        !ht::make_inclusion_proof(tree, a, path)) {
        return false;
    }
    mem->saved = path;
    auto const encoded = msm::encode(path, mem->bytes, policy);
    if (!encoded || *encoded != 74) {
        return false;
    }
    auto const codec = [&](std::string_view name, std::size_t bytes, auto run) {
        return bench("MS-SMT-V1", name, full, 2, 513, 256, bytes, sizeof(path) + 32,
                     sizeof(mem->empty), *encoded, 0, ready, run);
    };
    if (!codec("compress", sizeof(path),
               [&] { return msm::encode(path, mem->bytes, policy) == encoded; }) ||
        !codec("expand", *encoded, [&] {
            return msm::decode(std::span(mem->bytes).first(*encoded), path, policy) &&
                   path == mem->saved;
        })) {
        return false;
    }
    auto const changed = tree.replace(b, *left, path);
    if (!changed || changed->total_sum != 6) {
        return false;
    }
    auto const restore = [&] { return tree.replace(b, *right, path) == root; };
    auto const erase = [&] { return tree.replace(b, mem->empty[0], path) == singleton; };
    auto const measure = [&](std::string_view name, std::size_t calls, auto setup, auto run) {
        return bench("MS-SMT-V1", name, full, 2, 513, 256, sizeof(msm::commitment), sizeof(path),
                     sizeof(mem->arena) + sizeof(mem->empty), 0, calls, setup, run);
    };
    // Removing b reuses cached canonical empties until the top branch.
    return measure("insert", 256, erase, restore) &&
           measure("replace", 256, restore,
                   [&] { return tree.replace(b, *left, path) == changed; }) &&
           measure("remove", 1, restore, erase);
}

bool bench_mls(bool full) {
    namespace trees = webcpp::hash::trees;
    using boost::system::result;
    using sha256 = webcpp::hash::digests::sha2_256;
    using digest_type = std::array<std::uint8_t, 32>;
    // Independent SHA-256 over the four blank leaf preimages and three ordered parents.
    constexpr digest_type expected{
        0x02, 0xd4, 0x5c, 0xf7, 0xdf, 0xca, 0xc4, 0x61, 0x9c, 0xb3, 0xe2,
        0x43, 0x54, 0x76, 0x57, 0xf1, 0x38, 0xf7, 0x6f, 0xa6, 0xa1, 0xc3,
        0xb9, 0x40, 0xe7, 0xe2, 0x99, 0x27, 0x7a, 0xd2, 0x0a, 0x7d,
    };
    std::array<trees::fold_frame<std::size_t, digest_type>, 3> stack{};
    auto const child = [](std::size_t index,
                          std::size_t ordinal) -> result<std::optional<std::size_t>> {
        if (index % 2 == 0 || ordinal >= 2) {
            return std::optional<std::size_t>{};
        }
        std::size_t const delta = index == 3 ? 2 : 1;
        return std::optional{ordinal == 0 ? index - delta : index + delta};
    };
    auto const combine = [](std::size_t index, auto children) -> result<digest_type> {
        if (children.empty()) {
            return example::mls::leaf_hash<sha256, 32>(static_cast<std::uint32_t>(index / 2), {});
        }
        return example::mls::parent_hash<sha256, 32>({}, children[0], children[1]);
    };
    auto const sink = [](std::size_t, digest_type const&) -> result<void> { return {}; };
    auto const run = [&] {
        auto const root = trees::fold_hashes(std::size_t{3}, child, combine, sink, stack);
        return root && *root == expected;
    };
    // Four six-byte leaf preimages and three 68-byte parent preimages, one call per node.
    return bench(
        "MLS", "reduce", full, 4, 7, 2, 228, sizeof(stack), 0, 0, 7, [] { return true; }, run);
}

bool bench_forest(bool full) {
    namespace utr = webcpp::test::utreexo;
    namespace trees = webcpp::hash::trees;
    utr::profile policy;
    trees::basic_frontier<utr::digest, 5> stream;
    for (std::uint8_t i = 0; i < 15; ++i) {
        auto leaf = utr::fixture_leaf(i);
        if (!leaf || !stream.append(*leaf, policy)) {
            return false;
        }
    }
    utr::snapshot old_state{.leaves = 15};
    for (std::size_t level = 0; level < 4; ++level) {
        old_state.peaks[level] = stream.peak(level);
    }
    // Remove the singleton root. Its successor skips an empty root, then
    // makes three binary carries. This is a valid empty sibling proof.
    auto next_leaf = utr::fixture_leaf(15);
    if (!next_leaf) {
        return false;
    }
    auto expected = *next_leaf;
    for (std::size_t level = 1; level < 4; ++level) {
        auto const& peak = old_state.peaks[level];
        if (!peak) {
            return false;
        }
        auto const pair =
            policy.parent(utr::point{.height = level + 1, .offset = 0}, *peak, expected);
        if (!pair) {
            return false;
        }
        expected = *pair;
    }
    std::array targets{utr::node{.location = {.height = 0, .offset = 14}, .value = stream.peak(0)}};
    std::array<utr::digest, 1> additions{*next_leaf};
    std::array<utr::node, 1> pending{};
    std::array<utr::node, 1> removed{};
    std::array<utr::node, 7> added{};
    std::array<utr::point, 1> destroyed{};
    trees::forest_workspace<utr::digest> scratch{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };
    return bench(
        "Utreexo", "delete_insert", full, 15, 26, 3, 64,
        sizeof(pending) + sizeof(removed) + sizeof(added) + sizeof(destroyed) + sizeof(scratch),
        sizeof(old_state), 0, 3, [] { return true; },
        [&] {
            auto change = trees::update_forest(old_state, targets, {}, additions, scratch, policy);
            return change && change->next.leaves == 16 && change->next.peaks[4] == expected;
        });
}
}  // namespace

int main(int argc, char** argv) {
    std::span<char*> const given(argv, static_cast<std::size_t>(argc));
    bool const full = given.size() == 2 && std::string_view(given[1]) == "--measure";
    if (argc != 1 && !full) {
        return 1;
    }
    if (full) {
        std::cout
            << "protocol,algorithm,backend,target,compiler,compiler_version,optimization,"
               "leaf_count,node_count,tree_height,input_bytes,iterations,median_time_ns,p95_time_"
               "ns,"
               "time_per_leaf_ns,leaves_per_second,bytes_per_second,MiB_per_second,Mbit_per_second,"
               "hash_calls,cache_hits,cache_misses,allocation_count,allocated_bytes,workspace_peak,"
               "storage_bytes,proof_bytes,binary_size,samples_ns\n";
    }
    if (!hashes(full) || !sparse(full) || !bench_mls(full) || !bench_forest(full)) {
        return 1;
    }
    constexpr std::array<std::size_t, 9> sizes{
        1,     10,     100,     1000, 5000, 10000,  // Twenty-one samples.
        50000, 100000, 1000000,                     // Five samples.
    };
    for (auto const count : sizes) {
        digest root{};
        if (!construction(count, full, root) ||
            (count <= 100000 && !materialized(count, root, full))) {
            return 1;
        }
        if (!full && count == 100) {
            break;
        }
    }
}
