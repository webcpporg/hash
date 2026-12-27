// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <algorithm>
#include <array>
#include <bit>
#include <boost/core/lightweight_test.hpp>
#include <cstdint>
#include <iterator>
#include <limits>
#include <ranges>
#include <sstream>
#include <vector>
#include <webcpp/hash/trees.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/proof.hpp>

namespace t = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;
using number = std::uint32_t;

struct arithmetic {
    using commitment_type = number;
    static constexpr bool append_only = true;
    int calls = 0;
    int fail_at = -1;

    static result<number> leaf(t::position /*unused*/, number value) { return value; }

    result<number> parent(t::position /*unused*/, number a, number b) {
        if (++calls == fail_at) {
            return error::backend_failure;
        }
        return static_cast<number>((a * 31U) + b);
    }

    static result<number> unpaired(t::position /*unused*/, number value) { return value; }

    static result<number> empty_root() { return 0U; }
};

struct box {
    number value;

    explicit box(number n) : value(n) {}
};

struct boxes {
    using commitment_type = box;

    static result<box> leaf(t::position /*unused*/, number n) { return box(n); }

    static result<box> parent(t::position /*unused*/, box a, box b) {
        return box(a.value + b.value);
    }

    static result<box> unpaired(t::position /*unused*/, box a) { return a; }

    static result<box> empty_root() { return box(0); }
};

static void stream() {
    arithmetic p;
    t::basic_frontier<number, 3> f;
    std::array<number, 4> values{1, 2, 3, 4};
    auto r = t::compute_root(values, p, f);
    if (!BOOST_TEST(r.has_value())) {
        return;
    }
    BOOST_TEST_EQ(*r, 33U * 31 + 97);
    BOOST_TEST(*t::compute_root(values.begin(), values.end(), p, f) == *r);
    std::istringstream input("1 2 3 4");
    BOOST_TEST(*t::compute_root(std::views::istream<number>(input), p, f) == *r);

    struct record {
        number field;
    };

    BOOST_TEST(*t::compute_root(std::array<record, 2>{{{1}, {2}}}, p, f, &record::field) == 33);
    std::vector<bool> const bits{true, false};
    BOOST_TEST(*t::compute_root(bits, p, f, [](auto b) { return b ? 1U : 0U; }) == 31);
    t::basic_frontier<box, 3> other;
    boxes q;
    BOOST_TEST(t::compute_root(values, q, other)->value == 10);
    t::basic_frontier<number, 2> small;
    BOOST_TEST(t::compute_root(values, p, small).error() == error::invalid_output_size);
    BOOST_TEST_EQ(small.size(), 3U);
    auto before = small.root(p);
    p.fail_at = p.calls + 2;
    BOOST_TEST(f.append(3U, p));
    BOOST_TEST(f.append(4U, p).error() == error::backend_failure);
    BOOST_TEST_EQ(f.size(), 3U);
    BOOST_TEST(*small.root(p) == *before);
    BOOST_TEST(t::validate_frontier(small));
    f.clear();
    BOOST_TEST(f.empty());
    BOOST_TEST(t::append_range(f, std::span(values).first(2), p));
    BOOST_TEST(t::append_range(f, std::span(values).last(2), p));
    BOOST_TEST(*f.root(p) == *r);
    BOOST_TEST(t::compute_roots(values, p, f));
    BOOST_TEST_EQ(std::ranges::distance(f.roots()), 1);
}

using tree = t::basic_hash_tree<number, std::array<t::node_slot<number>, 7>>;

static void geometry() {
    t::topology shape(4);
    BOOST_TEST(!t::storage_size((std::numeric_limits<std::size_t>::max)()));
    BOOST_TEST(!t::validate_shape(t::topology(3)));
    BOOST_TEST_EQ(*t::storage_size(4), 7U);
    auto const order = [&](auto sequence, std::array<int, 7> expected) {
        auto positions =
            sequence | std::views::transform([&](auto pos) { return int(shape.in_order(pos)); });
        BOOST_TEST(std::ranges::equal(positions, expected));
    };
    order(shape.preorder(), {3, 1, 0, 2, 5, 4, 6});
    order(shape.inorder(), {0, 1, 2, 3, 4, 5, 6});
    order(shape.postorder(), {0, 2, 1, 4, 6, 5, 3});
    order(shape.breadth_first(), {3, 1, 5, 0, 2, 4, 6});
    auto const nodes = shape.postorder();
    using it = decltype(nodes.begin());
    static_assert(std::forward_iterator<it> && !std::bidirectional_iterator<it>);
    static_assert(std::same_as<std::iter_value_t<it>, t::position>);
    static_assert(std::same_as<std::iter_difference_t<it>, std::ptrdiff_t>);
    auto a = nodes.begin();
    auto b = a;
    auto const old = a++;
    BOOST_TEST(old == b && a != b);
    BOOST_TEST(++b == a);
    BOOST_TEST(std::ranges::distance(shape.subtree({1, 0})) == 3);
    BOOST_TEST(std::ranges::distance(shape.children({1, 1})) == 2);
    BOOST_TEST(std::ranges::distance(shape.levels()) == 3);
    BOOST_TEST(std::ranges::size(shape.leaves()) == 4);
    BOOST_TEST(std::ranges::equal(shape.leaves(), shape.level(0)));
    BOOST_TEST(std::ranges::empty(shape.level(3)));
    BOOST_TEST((shape.leaves()[3] == t::position{0, 3}));
    BOOST_TEST(std::ranges::distance(shape.internal_nodes()) == 3);
    BOOST_TEST(std::ranges::distance(shape.ancestors({0, 0})) == 2);
    BOOST_TEST(std::ranges::distance(shape.siblings({0, 0})) == 2);
    BOOST_TEST(std::ranges::distance(shape.path_steps({0, 0})) == 2);
}

static void changes() {
    arithmetic p;
    tree a(4);
    BOOST_TEST(a.empty());
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(a, p));
    BOOST_TEST(t::validate_hashes(a.view(), p).value());
    BOOST_TEST_EQ(a.size(), 7U);
    BOOST_TEST(!a.replace({0, 4}, 9));
    auto const original = a;
    auto b = a;
    BOOST_TEST(t::update_leaf(b, 0, 9U, p));
    p.calls = 0;
    BOOST_TEST(t::recompute_path(b, {0, 0}, p));
    BOOST_TEST_EQ(p.calls, 2);
    BOOST_TEST(t::update_leaf(b, 0, 8U, p));
    BOOST_TEST(t::update_leaf(b, 1, 7U, p));
    BOOST_TEST(std::ranges::distance(b.dirty_nodes()) == 2);
    p.calls = 0;
    p.fail_at = 2;
    BOOST_TEST(!t::recompute_dirty(b, p));
    BOOST_TEST(!b.root());
    BOOST_TEST(t::recompute_dirty(b, p));
    BOOST_TEST_EQ(p.calls, 3);
    BOOST_TEST(t::recompute_dirty(b, p));
    BOOST_TEST_EQ(p.calls, 3);
    BOOST_TEST(t::find_first_difference(a.view(), b.view())->value().offset == 0);
    BOOST_TEST(t::copy_changed_nodes(a, b.view(), p));
    BOOST_TEST(t::compare_roots(a.view(), b.view()).value());
    BOOST_TEST(!t::equal_subtrees(a.view(), original.view(), {1, 0}).value());
    std::array<t::node_slot<number>, 7> storage{};
    t::basic_hash_tree<number, std::span<t::node_slot<number>>> ext(4, storage, t::layout::inorder);
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(ext, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(ext, p));
    BOOST_TEST(t::compare_roots(ext.view(), original.view()).value());
    auto const& c = ext;
    auto even = c.leaves() |
                std::views::filter([](auto const& slot) { return *slot.value % 2 == 0; }) |
                std::views::transform([](auto const& slot) { return *slot.value; });
    BOOST_TEST(std::ranges::equal(even, std::array{2, 4}));
    a.clear();
    BOOST_TEST(a.empty());
    t::basic_hash_cache<number, 2> cache;
    BOOST_TEST(cache.insert_or_assign(1, {0, 0}, 0));
    BOOST_TEST(cache.find(1, {0, 0}) && !cache.find(2, {0, 0}));
    BOOST_TEST(cache.insert_or_assign(1, {0, 0}, 42));
    BOOST_TEST(*cache.find(1, {0, 0}) == 42);
    cache.invalidate(1, {.height = 0, .offset = 0});
    BOOST_TEST(!cache.find(1, {0, 0}));
    cache.erase(1, {.height = 0, .offset = 0});
    BOOST_TEST(cache.empty());
}

static void proofs() {
    arithmetic p;
    tree a(4);
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(a, p));
    auto const root = *a.root();
    t::basic_proof<number, 6> path;
    t::basic_proof<number, 6> other;
    t::basic_proof<number, 6> batch;
    BOOST_TEST(t::make_inclusion_proof(a.view(), 0, path));
    BOOST_TEST(t::make_inclusion_proof(a.view(), 1, other));
    BOOST_TEST(t::verify_inclusion(root, 1U, 0, 4, path.view(), p).value());
    BOOST_TEST(!t::verify_inclusion(root + 1, 1U, 0, 4, path.view(), p).value());
    BOOST_TEST(!t::verify_inclusion(root, 1U, 0, 4, path.view().first(1), p));
    p.fail_at = p.calls + 1;
    BOOST_TEST(t::verify_inclusion(root, 1U, 0, 4, path.view(), p).error() ==
               error::backend_failure);
    BOOST_TEST(!t::make_inclusion_proof(a.view(), 4, path));
    std::array<std::size_t, 2> indices{1, 0};
    BOOST_TEST(t::make_multiproof(a.view(), indices, batch));
    BOOST_TEST_EQ(batch.size(), 1U);
    std::array<number, 2> const values{2, 1};
    BOOST_TEST(t::verify_multiproof(root, indices, values, 4, batch.view(), p).value());
    indices[0] = 0;
    BOOST_TEST(!t::verify_multiproof(root, indices, values, 4, batch.view(), p));
    t::basic_proof<number, 6> merged;
    t::basic_proof<number, 6> recovered;
    BOOST_TEST(t::make_inclusion_proof(a.view(), 0, path));
    BOOST_TEST(t::merge_proofs(path.view(), other.view(), merged));
    BOOST_TEST(t::extract_proof(0, 4, merged.view(), recovered));
    BOOST_TEST(std::ranges::equal(path.view(), recovered.view()));
    BOOST_TEST(t::normalize_proof(merged));
    BOOST_TEST(t::normalize_proof(merged));
    BOOST_TEST(t::make_range_proof(a.view(), 0, 0, 2, path));
    BOOST_TEST(t::verify_range_proof(root, 0, 0, 4, std::array{1U, 2U}, path.view(), p).value());
    BOOST_TEST(!t::make_range_proof(a.view(), 0, 1, 2, path));
}

static void consistency() {
    arithmetic p;
    std::array<number, 9> leaves{1, 2, 3, 4, 5, 6, 7, 8, 9};
    for (std::size_t n = 0; n <= 9; ++n) {
        for (std::size_t m = 0; m <= n; ++m) {
            t::basic_frontier<number, 5> f;
            auto const old = *t::compute_root(std::span(leaves).first(m), p, f);
            auto const now = *t::compute_root(std::span(leaves).first(n), p, f);
            t::basic_proof<number, 10> proof;
            BOOST_TEST(t::make_consistency_proof(std::span(leaves).first(n), m, proof, p));
            auto ok = t::verify_consistency(old, now, m, n, proof.view(), p);
            BOOST_TEST(ok && *ok);
            BOOST_TEST(!t::verify_consistency(old, now, n + 1, n, proof.view(), p));
        }
    }
}

static void properties() {
    // Fixed seed and a separate bottom-up reference with explicit promotion.
    number state = 0x8d60ab31U;
    arithmetic p;
    for (std::size_t const size : {
             0,   1,   2,   3,   4,   5,    7,    8,    9,    15,   16,
             17,  31,  32,  33,  63,  64,   65,   127,  128,  129,  255,
             256, 257, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097,
         }) {
        std::vector<number> leaves(size);
        for (auto& leaf : leaves) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            leaf = state;
        }
        auto layer = leaves;
        while (layer.size() > 1) {
            std::vector<number> parents;
            for (std::size_t i = 0; i < layer.size(); i += 2) {
                parents.push_back(i + 1 == layer.size() ? layer[i]
                                                        : (layer[i] * 31U) + layer[i + 1]);
            }
            layer = std::move(parents);
        }
        number const expected = layer.empty() ? 0 : layer.front();
        t::basic_frontier<number, 14> work;
        p.calls = 0;
        BOOST_TEST(t::append_range(work, std::span(leaves).first(size / 2), p));
        BOOST_TEST(t::append_range(work, std::span(leaves).subspan(size / 2), p));
        BOOST_TEST_EQ(static_cast<std::size_t>(p.calls),
                      size - static_cast<std::size_t>(std::popcount(size)));
        BOOST_TEST(*work.root(p) == expected);
        BOOST_TEST(*t::compute_root(leaves, p, work) == expected);
        if (size == 0u) {
            continue;
        }
        auto const capacity = std::bit_ceil(size);
        using slots = std::vector<t::node_slot<number>>;
        t::basic_hash_tree<number, slots> store(capacity, slots((2 * capacity) - 1),
                                                t::layout::inorder, size);
        for (std::size_t i = 0; i < size; ++i) {
            BOOST_TEST(t::update_leaf(store, i, leaves[i], p));
        }
        BOOST_TEST(*t::recompute_dirty(store, p) == expected);
        BOOST_TEST(*t::validate_hashes(store.view(), p));
        t::basic_proof<number, 32> path;
        for (auto const index : std::array<std::size_t, 3>{0, size / 2, size - 1}) {
            BOOST_TEST(t::make_inclusion_proof(store.view(), index, path));
            BOOST_TEST(*t::verify_inclusion(expected, leaves[index], index, size, path.view(), p));
            BOOST_TEST(path.push({{0, 0}, 0}));
            BOOST_TEST(!t::verify_inclusion(expected, leaves[index], index, size, path.view(), p));
        }
        if (size > 1) {
            std::array const indices{size - 1, std::size_t{}};
            std::array const values{leaves.back(), leaves.front()};
            BOOST_TEST(t::make_multiproof(store.view(), indices, path));
            BOOST_TEST(*t::verify_multiproof(expected, indices, values, size, path.view(), p));
            BOOST_TEST(path.push({{0, 0}, 0}));
            BOOST_TEST(!t::verify_multiproof(expected, indices, values, size, path.view(), p));
        }
        leaves[size / 2] ^= 3;
        BOOST_TEST(t::update_leaf(store, size / 2, leaves[size / 2], p));
        BOOST_TEST(*t::recompute_dirty(store, p) == *t::compute_root(leaves, p, work));
    }
}

static void limits() {
    tree a(4);
    arithmetic p;
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(a, p));
    std::array<t::proof_node<number>, 4> output{};
    output.front().value = 42;
    output.back().value = 43;
    auto end = t::make_inclusion_proof(a.view(), 1, output.begin() + 1, output.end() - 1);
    BOOST_TEST(end && *end == output.end() - 1);
    BOOST_TEST(!t::make_inclusion_proof(a.view(), 1, output.begin() + 1, output.begin() + 2));
    BOOST_TEST(output.front().value == 42 && output.back().value == 43);
    t::basic_proof<number, 3> conflicting;
    BOOST_TEST(conflicting.push({{0, 0}, 1}));
    BOOST_TEST(conflicting.push({{0, 0}, 2}));
    BOOST_TEST(!t::normalize_proof(conflicting));
    t::basic_hash_cache<number, 1> cache;
    BOOST_TEST(cache.insert_or_assign(1, {}, 1));
    BOOST_TEST(!cache.insert_or_assign(2, {}, 2));
    BOOST_TEST(cache.size() == 1);
    cache.clear();
    BOOST_TEST(cache.empty());
    BOOST_TEST(a.replace({2, 0}, 99));
    BOOST_TEST(!*t::validate_hashes(a.view(), p));
    auto moved = a;
    BOOST_TEST(*moved.root() == 99);
    moved.clear();
    BOOST_TEST(!moved.root());
    BOOST_TEST(!moved.replace({80, 1}, 123));
    BOOST_TEST(!t::recompute_path(moved, {9, 0}, p));
    BOOST_TEST(!t::validate_hashes(moved.view(), p));
    BOOST_TEST(std::ranges::empty(t::topology(0).breadth_first()));
    BOOST_TEST(std::ranges::empty(t::topology(4).path_steps({99, 0})));
}

template <class Owner>
concept temporary_borrow = requires(Owner value) { std::move(value).leaves(); } ||
                           requires(Owner value) { std::move(value).nodes(); } ||
                           requires(Owner value) { std::move(value).dirty_nodes(); } ||
                           requires(Owner value) { std::move(value).roots(); };
static_assert(!temporary_borrow<tree>);
static_assert(!temporary_borrow<t::basic_frontier<number, 3>>);

static void branches() {
    tree a(4);
    arithmetic p;
    BOOST_TEST(!a.prune({1, 0}));
    BOOST_TEST(!a.invalidate_subtree({1, 3}));
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i + 1, p));
    }
    auto before = t::recompute_dirty(a, p);
    BOOST_TEST(a.invalidate_subtree({1, 0}));
    BOOST_TEST(!a.root());
    BOOST_TEST(!a.prune({1, 0}));
    p.calls = 0;
    BOOST_TEST(*t::recompute_dirty(a, p) == *before);
    BOOST_TEST(p.calls == 2);
    BOOST_TEST(a.capacity() == 7);
    BOOST_TEST(a.prune({1, 0}));
    BOOST_TEST(a.size() == 5 && *a.root() == *before);
    BOOST_TEST(!a.view().at({0, 0}));
    t::basic_proof<number, 3> path;
    static_assert(decltype(path)::capacity() == 3);
    static_assert(std::same_as<decltype(path.view()), t::proof_view<number>>);
    static_assert(std::same_as<t::multiproof_view<number>, t::proof_view<number>>);
    BOOST_TEST(path.capacity() == 3);
    BOOST_TEST(t::make_inclusion_proof(a.view(), 2, path));
    BOOST_TEST(*t::verify_inclusion(*before, 3, 2, 4, path.view(), p));
    BOOST_TEST(!t::make_inclusion_proof(a.view(), 0, path));
    std::vector<t::proof_node<number>> nodes;
    auto const output = std::back_inserter(nodes);
    BOOST_TEST(t::make_inclusion_proof(a.view(), 2, output, std::unreachable_sentinel));
    BOOST_TEST(*t::verify_inclusion(*before, 3, 2, 4, nodes, p));
    tree partial(4, {}, t::layout::breadth_first, 3);
    for (number i = 0; i < 3; ++i) {
        BOOST_TEST(t::update_leaf(partial, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(partial, p));
    BOOST_TEST(!t::make_range_proof(partial.view(), 0, 0, 2, path));
    BOOST_TEST(!t::make_multiproof(partial.view(), std::array{-1}, path));
    auto const maximum = (std::numeric_limits<std::size_t>::max() / 2) + 1;
    std::array<number, std::numeric_limits<std::size_t>::digits - 1> zeroes{};
    BOOST_TEST(
        *t::verify_multiproof(0U, std::array<unsigned, 1>{0}, std::array{0U}, maximum, zeroes, p));
}

struct audited_view : t::hash_tree_view<number> {
    result<number> at(t::position address) const {
        BOOST_TEST(contains(address));
        return hash_tree_view::at(address);
    }

    result<number> root() const { return error::backend_failure; }
};

static void verification_errors() {
    arithmetic p;
    tree partial(4, {}, t::layout::breadth_first, 3);
    for (number i = 0; i < 3; ++i) {
        BOOST_TEST(t::update_leaf(partial, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(partial, p));
    BOOST_TEST(t::validate_hashes(audited_view{partial.view()}, p).error() ==
               error::backend_failure);
    t::basic_proof<number, 0> full;
    t::basic_proof<number, 8> path;
    std::array<number, 9> const leaves{1, 2, 3, 4, 5, 6, 7, 8, 9};
    BOOST_TEST(!t::make_consistency_proof(leaves, 10, path, p));
    BOOST_TEST(!t::make_consistency_proof(leaves, 1, full, p));
    BOOST_TEST(!t::make_consistency_proof(leaves, 3, full, p));
    for (int i = 1; i <= 4; ++i) {
        p.calls = 0;
        p.fail_at = i;
        BOOST_TEST(t::make_consistency_proof(leaves, 1, path, p).error() == error::backend_failure);
    }
    p.fail_at = -1;
    BOOST_TEST(t::make_consistency_proof(leaves, 3, path, p));
    BOOST_TEST(!t::verify_consistency(0, 0, 3, 9, path.view().first(0), p));
    BOOST_TEST(!t::verify_consistency(0, 0, 3, 9, path.view().first(1), p));
    BOOST_TEST(!t::verify_consistency(0, 0, 3, 9, path.view().subspan(1), p));
    BOOST_TEST(!t::verify_consistency(0, 0, 3, 3, path.view(), p));
    BOOST_TEST(!t::verify_consistency(0, 0, 0, 3, path.view(), p));
    for (int i = 1; i <= 4; ++i) {
        p.calls = 0;
        p.fail_at = i;
        BOOST_TEST(t::verify_consistency(0, 0, 3, 9, path.view(), p).error() ==
                   error::backend_failure);
    }
    p.fail_at = -1;
    BOOST_TEST(!t::make_multiproof(partial.view(), std::array<unsigned, 0>{}, path));
    BOOST_TEST(!t::make_multiproof(partial.view(), std::array{0U}, full));
    BOOST_TEST(!t::verify_multiproof(0, std::array{0U}, std::array{0U, 1U}, 3, path.view(), p));
    BOOST_TEST(!t::verify_multiproof(0, std::array{0U}, std::array{0U}, 3, full.view(), p));
    BOOST_TEST(!t::verify_range_proof(0, 99, 0, 4, leaves, full.view(), p));
    BOOST_TEST(!t::extract_proof(4, 4, path.view(), full));
    BOOST_TEST(!t::extract_proof(0, 4, full.view(), path));
    BOOST_TEST(!t::make_inclusion_proof(partial.view(), 0, full));
    BOOST_TEST(t::make_inclusion_proof(partial.view(), 0, path));
    BOOST_TEST(!t::merge_proofs(path.view(), path.view(), full));
    auto const first = *path.begin();
    BOOST_TEST(path.push(first));
    BOOST_TEST(t::normalize_proof(path));
    BOOST_TEST(path.size() == 2);
    BOOST_TEST(!t::verify_inclusion(0, 0, 1, 3, path.view(), p));
    BOOST_TEST(!t::verify_inclusion(0, 0, 3, 3, path.view(), p));
    p.fail_at = p.calls + 1;
    BOOST_TEST(t::validate_hashes(partial.view(), p).error() == error::backend_failure);
    BOOST_TEST(!t::update_leaf(partial, 3, 4, p));
    tree missing(4);
    BOOST_TEST(!t::compare_roots(partial.view(), missing.view()));
    BOOST_TEST(!t::compare_roots(missing.view(), missing.view()));
    BOOST_TEST(!t::find_first_difference(missing.view(), missing.view()));
    BOOST_TEST(!t::copy_changed_nodes(missing, missing.view(), p));
}

int main() {
    verification_errors();
    branches();
    properties();
    limits();
    stream();
    geometry();
    changes();
    proofs();
    consistency();
    return boost::report_errors();
}
