// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The opt-in fixture driver verifies the hashes and integer coordinates in C++.
#include <webcpp/hash/trees/forest.hpp>

#include "../support/hex.hpp"
#include "../support/utreexo.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace webcpp::test::utreexo {
namespace {

void require(bool success) {
    if (!success) {
        std::exit(boost::report_errors());
    }
}

template <class T>
T read() {
    T value{};
    require(BOOST_TEST(static_cast<bool>(std::cin >> value)));
    return value;
}

template <class T>
std::vector<T> list() {
    std::vector<T> items(read<std::size_t>());
    for (auto& item : items) {
        item = read<T>();
    }
    return items;
}

std::vector<digest> hashes() {
    std::vector<digest> items(read<std::size_t>());
    for (auto& item : items) {
        auto const raw = from_hex(read<std::string>());
        require(BOOST_TEST(raw.size() == item.size()));
        std::ranges::copy(raw, item.begin());
    }
    return items;
}

std::vector<digest> prehashed(std::vector<std::uint64_t> const& values) {
    std::vector<digest> items;
    for (auto const value : values) {
        require(BOOST_TEST(value <= 255));
        auto leaf = fixture_leaf(static_cast<std::uint8_t>(value));
        require(BOOST_TEST(leaf.has_value()));
        items.push_back(*leaf);
    }
    return items;
}

// Rust fixture coordinates count rows from the bottom, using the local depth.
// Both implementations expose the same row and column in a fixed 63-row frame.
point decode(std::uint64_t label, std::uint64_t leaves) {
    std::size_t const depth =
        leaves == 0 ? 0 : static_cast<std::size_t>(std::bit_width(leaves - 1));
    std::size_t height = 0;
    while (height <= depth) {
        auto width = std::uint64_t{1} << (depth - height);
        if (label < width) {
            return {.height = height, .offset = label};
        }
        label -= width;
        ++height;
    }
    require(BOOST_TEST(false));
    return {};
}

std::vector<node> pair_nodes(std::uint64_t leaves, std::vector<std::uint64_t> const& labels,
                             std::vector<digest> const& values) {
    require(BOOST_TEST(labels.size() == values.size()));
    std::vector<node> result_nodes;
    for (std::size_t index = 0; index < labels.size(); ++index) {
        node item{.location = decode(labels[index], leaves), .value = values[index]};
        if (values[index] == digest{}) {
            item.value.reset();
        }
        result_nodes.push_back(item);
    }
    return result_nodes;
}

snapshot roots(std::uint64_t leaves) {
    snapshot state{.leaves = leaves};
    auto values = hashes();
    require(BOOST_TEST(values.size() == static_cast<std::size_t>(std::popcount(leaves))));
    for (std::size_t height = 0; height < 63; ++height) {
        if (((leaves >> height) & 1U) != 0u) {
            if (values.back() != digest{}) {
                state.peaks[height] = values.back();
            }
            values.pop_back();
        }
    }
    return state;
}

struct decoder {
    std::span<digest const> input;

    result<digest> operator()(point /*location*/) {
        if (input.empty()) {
            return hash::error::invalid_parameters;
        }
        auto value = input.front();
        input = input.subspan(1);
        return value;
    }
};

struct batch {
    std::vector<node> targets;
    std::vector<node> proof;
};

batch witness(std::uint64_t leaves, std::string const& kind) {
    auto const labels = list<std::uint64_t>();
    std::vector<digest> values;
    if (kind == "delete") {
        values = prehashed(labels);
    } else if (kind == "verify") {
        values = prehashed(list<std::uint64_t>());
    } else {
        values = hashes();
    }
    auto siblings = hashes();
    auto targets = pair_nodes(leaves, labels, values);
    std::vector<node> proof(siblings.size());
    std::vector<node> pending(targets.size());
    decoder reader{siblings};
    auto count = trees::make_forest_proof<digest>(leaves, targets, reader, pending, proof);
    require(BOOST_TEST(count && *count == proof.size() && reader.input.empty()));
    return {.targets = targets, .proof = proof};
}

bool same_node(node const& a, node const& b) {
    return a.location == b.location && a.value == b.value;
}

// UTR-018. Check both complete ordered traces, including vacant slots.
void check_trace(trees::forest_update<digest> const& changes) {
    auto labels = list<std::uint64_t>();
    auto removed = pair_nodes(changes.previous_leaves, labels, hashes());
    labels = list<std::uint64_t>();
    auto added = pair_nodes(changes.next.leaves, labels, hashes());
    BOOST_TEST(std::ranges::equal(changes.removed, removed, same_node));
    BOOST_TEST(std::ranges::equal(changes.added, added, same_node));
    std::vector<point> destroyed;
    for (auto const encoded : list<std::uint64_t>()) {
        destroyed.push_back(decode(encoded, changes.next.leaves));
    }
    BOOST_TEST(std::ranges::equal(changes.destroyed, destroyed));
}

// UTR-019. Read expected targets only after the retained proof is rebuilt.
void check_cache(snapshot const& state, trees::forest_update<digest> const& changes,
                 profile& policy) {
    auto remembers = list<std::size_t>();
    auto old = witness(state.leaves, "cache");
    std::array<node, 64> pending{};
    std::array<node, 64> targets{};
    std::array<node, 64> proof{};
    auto counts = trees::update_forest_proof(state, old.targets, old.proof, changes, remembers,
                                             pending, targets, proof, policy);
    require(BOOST_TEST(counts.has_value()));
    auto const retained = std::span(targets).first(counts->targets);
    auto verified = trees::verify_forest_proof(
        changes.next, retained, std::span(proof).first(counts->siblings), pending, policy);
    BOOST_TEST(verified && *verified);
    BOOST_TEST(changes.next.peaks == roots(changes.next.leaves).peaks);
    auto const labels = list<std::uint64_t>();
    auto expected = pair_nodes(changes.next.leaves, labels, hashes());
    BOOST_TEST(std::ranges::equal(retained, expected, same_node));
}

void run(std::string const& kind) {
    profile policy;
    snapshot state;
    std::array<node, 64> pending{};
    std::array<node, 64> removed{};
    std::array<node, 512> added{};
    std::array<point, 63> destroyed{};
    trees::forest_workspace<digest> const workspace{
        .pending = pending,
        .removed = removed,
        .added = added,
        .destroyed = destroyed,
    };
    if (kind == "insert" || kind == "delete") {
        // UTR-007
        auto inputs = prehashed(list<std::uint64_t>());
        auto built = trees::update_forest(state, {}, {}, inputs, workspace, policy);
        require(BOOST_TEST(built.has_value()));
        state = built->next;
        if (kind == "insert") {
            BOOST_TEST(state.peaks == roots(state.leaves).peaks);
            return;
        }
    } else {
        state = roots(read<std::uint64_t>());
    }

    auto inputs = witness(state.leaves, kind);
    if (kind == "verify") {
        // UTR-008, UTR-009, UTR-010, UTR-011, UTR-012, UTR-013
        auto valid =
            trees::verify_forest_proof(state, inputs.targets, inputs.proof, pending, policy);
        auto const expected = read<bool>();
        BOOST_TEST(valid && *valid == expected);
        return;
    }
    // UTR-015, UTR-016, UTR-017
    std::vector<digest> additions;
    if (kind != "delete") {
        additions = prehashed(list<std::uint64_t>());
    }
    auto changes =
        trees::update_forest(state, inputs.targets, inputs.proof, additions, workspace, policy);
    require(BOOST_TEST(changes.has_value()));
    BOOST_TEST(changes->previous_leaves == state.leaves);
    BOOST_TEST(changes->next.leaves == state.leaves + additions.size());
    if (kind == "delete") {
        BOOST_TEST(changes->next.peaks == roots(state.leaves).peaks);
    } else if (kind == "update") {
        check_trace(*changes);
    } else {
        require(BOOST_TEST(kind == "cache"));
        check_cache(state, *changes, policy);
    }
}
}  // namespace
}  // namespace webcpp::test::utreexo

int main() {
    auto const expected = webcpp::test::utreexo::read<std::size_t>();
    std::string kind;
    std::size_t count = 0;
    while (std::cin >> kind) {
        webcpp::test::utreexo::run(kind);
        ++count;
    }
    BOOST_TEST(count > 0 && count == expected);
    return boost::report_errors();
}
