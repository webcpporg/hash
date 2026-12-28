// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/trees.hpp>
#include <webcpp/hash/trees/hash_tree.hpp>
#include <webcpp/hash/trees/proof.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iterator>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <sstream>
#include <type_traits>
#include <utility>
#include <vector>

namespace {
namespace t = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;
using number = std::uint32_t;

struct arithmetic {
    using commitment_type = number;
    static constexpr bool append_only = true;
    int calls = 0;
    int fail_at = -1;
    bool reject_leaf = false;
    bool reject_empty = false;

    [[nodiscard]] result<number> leaf(t::position /*unused*/, number value) const {
        if (reject_leaf) {
            return error::backend_failure;
        }
        return value;
    }

    result<number> parent(t::position /*unused*/, number a, number b) {
        if (++calls == fail_at) {
            return error::backend_failure;
        }
        return static_cast<number>((a * 31U) + b);
    }

    static result<number> unpaired(t::position /*unused*/, number value) { return value; }

    [[nodiscard]] result<number> empty_root() const {
        if (reject_empty) {
            return error::backend_failure;
        }
        return 0U;
    }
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

void projections(arithmetic& p, t::basic_frontier<number, 3>& f) {
    struct record {
        number field;
    };

    BOOST_TEST(*t::compute_root(std::array<record, 2>{{{1}, {2}}}, p, f, &record::field) == 33);
    // GEN-009. A const vector<bool> would yield a bool instead of a proxy.
    std::vector<bool> bits(2);
    bits.front() = true;
    using proxy = std::vector<bool>::reference;
    static_assert(std::same_as<std::ranges::range_reference_t<decltype(bits)>, proxy>);
    BOOST_TEST(t::compute_root(bits, p, f, [](proxy b) { return b ? 1U : 0U; }) == 31U);
}

// GEN-007, GEN-020. A two-leaf consumer backed only by a caller-owned span.
struct pair_workspace {
    std::span<number, 2> slots;
    std::size_t count{};
    unsigned queries{};

    void clear() { count = 0; }

    result<void> append(number input, arithmetic& policy) {
        if (count == slots.size()) {
            return error::invalid_output_size;
        }
        auto const value = policy.leaf({.height = 0, .offset = count}, input);
        if (!value) {
            return value.error();
        }
        slots[count++] = *value;
        return {};
    }

    result<number> root(arithmetic& policy) {
        ++queries;
        if (count != slots.size()) {
            return error::invalid_parameters;
        }
        return policy.parent({.height = 1, .offset = 0}, slots[0], slots[1]);
    }
};

void external_workspace() {
    arithmetic policy;
    std::array<number, 2> storage{};
    pair_workspace workspace{.slots = storage};
    std::array const input{1U, 2U, 3U};
    BOOST_TEST(t::compute_root(input, policy, workspace).error() == error::invalid_output_size);
    BOOST_TEST_EQ(workspace.queries, 0U);
    BOOST_TEST(t::compute_root(input.begin(), input.begin() + 2, policy, workspace) == 33U);
    BOOST_TEST(t::compute_root(std::span(input).last(2), policy, workspace) == 65U);
    BOOST_TEST_EQ(workspace.queries, 2U);
    BOOST_TEST_EQ(storage.front(), 2U);
    BOOST_TEST_EQ(storage.back(), 3U);
}

void stream() {
    arithmetic p;
    t::basic_frontier<number, 3> f;
    std::array<number, 4> values{1, 2, 3, 4};
    auto r = t::compute_root(values, p, f);
    if (!BOOST_TEST(r.has_value())) {
        return;
    }
    BOOST_TEST_EQ(*r, (33U * 31) + 97);
    BOOST_TEST(*t::compute_root(values.begin(), values.end(), p, f) == *r);
    std::istringstream input("1 2 3 4");
    BOOST_TEST(*t::compute_root(std::views::istream<number>(input), p, f) == *r);

    projections(p, f);
    t::basic_frontier<box, 3> other;
    boxes q;
    BOOST_TEST(t::compute_root(values, q, other)->value == 10);
    t::basic_frontier<number, 2> small;
    BOOST_TEST(t::compute_root(values, p, small).error() == error::invalid_output_size);
    BOOST_TEST_EQ(small.size(), 3U);
    BOOST_TEST(t::validate_frontier(small));
    // GEN-026. Fail the second carry after the first parent has succeeded.
    f.clear();
    if (!BOOST_TEST(t::append_range(f, std::span(values).first(3), p))) {
        return;
    }
    auto const before = f.root(p);
    if (!BOOST_TEST(before.has_value())) {
        return;
    }
    p.fail_at = p.calls + 2;
    BOOST_TEST(f.append(4U, p).error() == error::backend_failure);
    BOOST_TEST_EQ(f.size(), 3U);
    BOOST_TEST(t::validate_frontier(f));
    BOOST_TEST(f.root(p) == *before);
    BOOST_TEST(f.append(4U, p));
    BOOST_TEST(f.root(p) == *r);
    f.clear();
    BOOST_TEST(f.empty());
    BOOST_TEST(t::append_range(f, std::span(values).first(2), p));
    BOOST_TEST(t::append_range(f, std::span(values).last(2), p));
    BOOST_TEST(*f.root(p) == *r);
    BOOST_TEST(t::compute_roots(values, p, f));
    BOOST_TEST_EQ(std::ranges::distance(f.roots()), 1);
}

using tree = t::basic_hash_tree<number, std::array<t::node_slot<number>, 7>>;

void iterator_copies(t::topology const& shape) {
    auto const nodes = shape.postorder();
    using it = decltype(nodes.begin());
    static_assert(std::forward_iterator<it> && !std::bidirectional_iterator<it>);
    static_assert(std::same_as<std::iter_value_t<it>, t::position>);
    static_assert(std::same_as<std::iter_reference_t<it>, t::position>);
    static_assert(std::same_as<std::iter_difference_t<it>, std::ptrdiff_t>);
    static_assert(
        std::same_as<std::iterator_traits<it>::iterator_category, std::forward_iterator_tag>);
    auto a = nodes.begin();
    auto b = a;
    auto const old = a++;
    BOOST_TEST(old == b && a != b);
    BOOST_TEST((*b == t::position{0, 0} && *a == t::position{0, 1}));
    BOOST_TEST(++b == a);
    // GEN-011. Once the stream advances, consume only the active copy.
    std::istringstream input("1 2 3");
    using reader = std::istream_iterator<number>;
    static_assert(std::input_iterator<reader> && !std::forward_iterator<reader>);
    reader const first(input);
    auto active = first;
    BOOST_TEST(first == active);
    if (!BOOST_TEST(active != reader{})) {
        return;
    }
    BOOST_TEST_EQ(*active++, 1U);
    arithmetic policy;
    t::basic_frontier<number, 2> work;
    BOOST_TEST(t::compute_root(active, reader{}, policy, work) == 65U);
}

void geometry() {
    t::topology shape(4);
    BOOST_TEST(!t::storage_size(std::numeric_limits<std::size_t>::max()));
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
    iterator_copies(shape);
    // GEN-013. Include both right and left steps on the path to the root.
    using pos = t::position;
    BOOST_TEST(
        std::ranges::equal(shape.subtree({1, 0}), std::array{pos{1, 0}, pos{0, 0}, pos{0, 1}}));
    BOOST_TEST(std::ranges::equal(shape.children({1, 1}), std::array{pos{0, 2}, pos{0, 3}}));
    BOOST_TEST(std::ranges::distance(shape.levels()) == 3);
    BOOST_TEST(std::ranges::size(shape.leaves()) == 4);
    BOOST_TEST(std::ranges::equal(shape.leaves(), shape.level(0)));
    BOOST_TEST(std::ranges::empty(shape.level(3)));
    BOOST_TEST((shape.leaves()[3] == t::position{0, 3}));
    BOOST_TEST(std::ranges::distance(shape.internal_nodes()) == 3);
    BOOST_TEST(std::ranges::equal(shape.ancestors({0, 2}), std::array{pos{1, 1}, pos{2, 0}}));
    BOOST_TEST(std::ranges::equal(shape.siblings({0, 2}), std::array{pos{0, 3}, pos{1, 0}}));
    auto const steps = shape.path_steps({.height = 0, .offset = 2});
    if (BOOST_TEST(std::ranges::size(steps) == 2)) {
        BOOST_TEST((steps[0].ancestor == pos{1, 1} && steps[0].sibling == pos{0, 3}));
        BOOST_TEST((steps[1].ancestor == pos{2, 0} && steps[1].sibling == pos{1, 0}));
    }
    BOOST_TEST(std::ranges::empty(shape.path_steps(shape.root())));
}

void external_layout(tree const& original, arithmetic& p) {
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
}

void cache_values() {
    t::basic_hash_cache<number, 2> cache;
    BOOST_TEST(cache.insert_or_assign(1, {0, 0}, 0));
    auto const* zero = cache.find(1, {.height = 0, .offset = 0});
    BOOST_TEST(zero && *zero == 0);
    BOOST_TEST(!cache.find(1, {.height = 0, .offset = 1}) && !cache.find(2, {0, 0}));
    BOOST_TEST(cache.insert_or_assign(1, {0, 0}, 42));
    BOOST_TEST(*cache.find(1, {.height = 0, .offset = 0}) == 42);
    cache.invalidate(1, {.height = 0, .offset = 0});
    BOOST_TEST(!cache.find(1, {.height = 0, .offset = 0}));
    cache.erase(1, {.height = 0, .offset = 0});
    BOOST_TEST(cache.empty());
}

void partial_slots(arithmetic& p) {
    // GEN-017. Leaf three has a physical slot but no logical node.
    using slots = std::vector<t::node_slot<number>>;
    t::basic_hash_tree<number, slots> partial(4, slots(7), t::layout::breadth_first, 3);
    for (number i = 0; i < 3; ++i) {
        BOOST_TEST(t::update_leaf(partial, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(partial, p) == 33U);
    BOOST_TEST(partial.view().shape().contains({0, 3}));
    BOOST_TEST(!partial.view().contains({0, 3}));
    BOOST_TEST(!partial.view().at({0, 3}));
    BOOST_TEST(partial.view().at({0, 0}) == 0U);
    cache_values();
    // GEN-021. A copy owns its slots independently of a moved and rebuilt tree.
    auto const snapshot = partial;
    auto moved = std::move(partial);
    BOOST_TEST(moved.root() == 33U);
    moved.clear();
    BOOST_TEST(moved.empty() && !moved.root() && moved.capacity() == 7);
    for (number i = 0; i < 3; ++i) {
        BOOST_TEST(t::update_leaf(moved, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(moved, p) == (33U * 31) + 3);
    BOOST_TEST(snapshot.root() == 33U && snapshot.view().at({0, 0}) == 0U);
}

void changed_paths(tree& b, arithmetic& p) {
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
}

void changes() {
    arithmetic p;
    tree a(4);
    BOOST_TEST(a.empty());
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(a, p));
    BOOST_TEST(t::validate_hashes(a.view(), p).value());
    BOOST_TEST_EQ(a.size(), 7U);
    BOOST_TEST(!a.replace({.height = 0, .offset = 4}, 9));
    auto const original = a;
    auto b = a;
    changed_paths(b, p);
    auto const difference = t::find_first_difference(a.view(), b.view());
    BOOST_TEST(difference && *difference && (**difference).offset == 0);
    BOOST_TEST(t::copy_changed_nodes(a, b.view(), p));
    BOOST_TEST(t::compare_roots(a.view(), b.view()).value());
    BOOST_TEST(!t::equal_subtrees(a.view(), original.view(), {1, 0}).value());
    external_layout(original, p);
    a.clear();
    BOOST_TEST(a.empty());
    partial_slots(p);
}

void merged_paths(tree const& a, number root, t::basic_proof<number, 6>& path,
                  t::basic_proof<number, 6> const& other, arithmetic& p) {
    t::basic_proof<number, 6> merged;
    t::basic_proof<number, 6> recovered;
    BOOST_TEST(t::make_inclusion_proof(a.view(), 0, path));
    BOOST_TEST(t::merge_proofs(path.view(), other.view(), merged));
    // GEN-040. Each path recovered from the union authenticates independently.
    for (number i = 0; i < 2; ++i) {
        BOOST_TEST(t::extract_proof(i, 4, merged.view(), recovered));
        BOOST_TEST(std::ranges::equal(i == 0 ? path.view() : other.view(), recovered.view()));
        BOOST_TEST(t::verify_inclusion(root, i + 1, i, 4, recovered.view(), p) == true);
    }
}

void proofs() {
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
    if (!BOOST_TEST(batch.size() == 1)) {
        return;
    }
    std::array<number, 2> const values{2, 1};
    BOOST_TEST(t::verify_multiproof(root, indices, values, 4, batch.view(), p).value());
    // GEN-039. The same witness position cannot carry two commitments.
    auto conflict = *batch.begin();
    conflict.value ^= 1U;
    std::array const duplicates{*batch.begin(), conflict};
    BOOST_TEST(t::verify_multiproof(root, indices, values, 4, duplicates, p).error() ==
               error::invalid_parameters);
    indices[0] = 0;
    BOOST_TEST(!t::verify_multiproof(root, indices, values, 4, batch.view(), p));
    merged_paths(a, root, path, other, p);
    BOOST_TEST(t::make_range_proof(a.view(), 0, 0, 2, path));
    BOOST_TEST(t::verify_range_proof(root, 0, 0, 4, std::array{1U, 2U}, path.view(), p).value());
    BOOST_TEST(!t::make_range_proof(a.view(), 0, 1, 2, path));
}

// The same arithmetic applies to a two-bit key. A pair of zeroes yields zero.
struct sparse_pairs {
    using key_type = number;
    using commitment_type = number;
    static constexpr std::size_t depth = 2;

    static bool bit(number key, std::size_t level) noexcept {
        return ((key >> (depth - level - 1)) & 1U) != 0;
    }

    static result<number> empty_at(std::size_t /*level*/) { return 0U; }

    static result<number> parent(std::size_t&&, number, number) = delete;

    static result<number> parent(std::size_t const& /*level*/, number left, number right) {
        return arithmetic{}.parent({}, left, right);
    }
};

void compressed_path(t::basic_proof<number, 3> const& path, number root, number leaf) {
    std::array const siblings{path.view()[0].value, path.view()[1].value};
    std::array<number, 1> retained{};
    std::array<std::uint8_t, 1> mask{};
    sparse_pairs const policy;
    BOOST_TEST(t::compress_proof(siblings, retained, mask, policy) == 1U);
    BOOST_TEST(mask.front() == 1 && retained.front() == siblings.back());
    std::array<number, 2> restored{};
    BOOST_TEST(t::expand_proof(retained, mask, restored, policy));
    BOOST_TEST(restored == siblings);
    BOOST_TEST(t::verify_inclusion(root, 0U, leaf, restored, policy) == true);
}

// GEN-025, GEN-041. Preserve a later sibling when removing a duplicate in place.
void transformations() {
    arithmetic p;
    tree source(4);
    std::array<number, 4> const leaves{1, 0, 3, 4};
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        BOOST_TEST(t::update_leaf(source, i, leaves[i], p));
    }
    auto const root = t::recompute_dirty(source, p);
    t::basic_proof<number, 3> path;
    if (!BOOST_TEST(root && t::make_inclusion_proof(source.view(), 0, path) && path.size() == 2)) {
        return;
    }
    auto const canonical = path;
    path.clear();
    BOOST_TEST(path.push(canonical.view()[0]));
    BOOST_TEST(path.push(canonical.view()[0]));
    BOOST_TEST(path.push(canonical.view()[1]));
    for (int pass = 0; pass < 2; ++pass) {
        if (!BOOST_TEST(t::normalize_proof(path) && std::ranges::equal(path, canonical))) {
            return;
        }
    }
    compressed_path(path, *root, leaves.front());
    BOOST_TEST(source.prune({1, 1}));
    BOOST_TEST(source.root() == *root);
    BOOST_TEST(t::make_inclusion_proof(source.view(), 0, path));
    BOOST_TEST(std::ranges::equal(path, canonical));
    BOOST_TEST(t::verify_inclusion(*root, leaves.front(), 0, 4, path.view(), p) == true);
}

void consistency() {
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
            BOOST_TEST(t::verify_consistency(old ^ 1U, now, m, n, proof.view(), p) == false);
            if (m != 0 || n == 0) {
                BOOST_TEST(t::verify_consistency(old, now ^ 1U, m, n, proof.view(), p) == false);
            }
            BOOST_TEST(!t::verify_consistency(old, now, n + 1, n, proof.view(), p));
        }
    }
}

number reference_root(std::vector<number> layer) {
    while (layer.size() > 1) {
        std::vector<number> parents;
        for (std::size_t i = 0; i < layer.size(); i += 2) {
            parents.push_back(i + 1 == layer.size() ? layer[i] : (layer[i] * 31U) + layer[i + 1]);
        }
        layer = std::move(parents);
    }
    return layer.empty() ? 0 : layer.front();
}

using dynamic_tree = t::basic_hash_tree<number, std::vector<t::node_slot<number>>>;

void property_proofs(dynamic_tree const& store, std::vector<number> const& leaves, number expected,
                     arithmetic& p) {
    auto const size = leaves.size();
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
}

void property_update(std::vector<number>& leaves, number expected, arithmetic& p,
                     t::basic_frontier<number, 14>& work) {
    auto const size = leaves.size();
    auto const capacity = std::bit_ceil(size);
    using slots = std::vector<t::node_slot<number>>;
    t::basic_hash_tree<number, slots> store(capacity, slots((2 * capacity) - 1), t::layout::inorder,
                                            size);
    for (std::size_t i = 0; i < size; ++i) {
        BOOST_TEST(t::update_leaf(store, i, leaves[i], p));
    }
    BOOST_TEST(*t::recompute_dirty(store, p) == expected);
    BOOST_TEST(*t::validate_hashes(store.view(), p));
    property_proofs(store, leaves, expected, p);
    leaves[size / 2] ^= 3U;
    BOOST_TEST(t::update_leaf(store, size / 2, leaves[size / 2], p));
    BOOST_TEST(*t::recompute_dirty(store, p) == *t::compute_root(leaves, p, work));
}

void properties() {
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
        auto const expected = reference_root(leaves);
        t::basic_frontier<number, 14> work;
        p.calls = 0;
        BOOST_TEST(t::append_range(work, std::span(leaves).first(size / 2), p));
        BOOST_TEST(t::append_range(work, std::span(leaves).subspan(size / 2), p));
        BOOST_TEST_EQ(static_cast<std::size_t>(p.calls),
                      size - static_cast<std::size_t>(std::popcount(size)));
        BOOST_TEST(*work.root(p) == expected);
        BOOST_TEST(*t::compute_root(leaves, p, work) == expected);
        if (size != 0u) {
            property_update(leaves, expected, p, work);
        }
    }
}

// GEN-024. Unlike back_insert_iterator, advancing this cursor is observable.
struct proof_cursor {
    using difference_type = std::ptrdiff_t;
    std::span<t::proof_node<number>> slots;
    std::size_t steps{};

    auto& operator*() const { return slots[steps]; }

    proof_cursor& operator++() {
        ++steps;
        return *this;
    }

    proof_cursor operator++(int) {
        auto previous = *this;
        ++*this;
        return previous;
    }

    bool operator==(std::default_sentinel_t /*end*/) const { return steps == slots.size(); }
};

static_assert(std::output_iterator<proof_cursor, t::proof_node<number>>);
static_assert(std::sentinel_for<std::default_sentinel_t, proof_cursor>);

void proof_output(tree const& a) {
    std::array<t::proof_node<number>, 4> output{};
    output.front().value = 42;
    output.back().value = 43;
    auto end = t::make_inclusion_proof(a.view(), 1, output.begin() + 1, output.end() - 1);
    BOOST_TEST(end && *end == output.end() - 1);
    std::array<t::proof_node<number>, 2> written{};
    auto cursor =
        t::make_inclusion_proof(a.view(), 1, proof_cursor{.slots = written}, std::default_sentinel);
    BOOST_TEST(cursor && cursor->steps == written.size() && *cursor == std::default_sentinel);
    BOOST_TEST(std::ranges::equal(written, std::span(output).subspan(1, 2)));
    BOOST_TEST(!t::make_inclusion_proof(a.view(), 1, output.begin() + 1, output.begin() + 2));
    BOOST_TEST(output.front().value == 42 && output.back().value == 43);
}

void limits() {
    tree a(4);
    arithmetic p;
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(a, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(a, p));
    proof_output(a);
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
    BOOST_TEST(a.replace({.height = 2, .offset = 0}, 99));
    BOOST_TEST(!*t::validate_hashes(a.view(), p));
    BOOST_TEST(a.root() == 99U);
    a.clear();
    BOOST_TEST(!a.root());
    BOOST_TEST(!a.replace({80, 1}, 123));
    BOOST_TEST(!t::recompute_path(a, {9, 0}, p));
    BOOST_TEST(!t::validate_hashes(a.view(), p));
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

void partial_proofs(t::basic_proof<number, 3>& path, arithmetic& p) {
    tree partial(4, std::array<t::node_slot<number>, 7>(), t::layout::breadth_first, 3);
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

void branches() {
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
    partial_proofs(path, p);
}

struct borrowed_slots {
    t::hash_tree_view<number> source;

    [[nodiscard]] auto shape() const { return source.shape(); }

    [[nodiscard]] bool valid() const { return source.valid(); }

    [[nodiscard]] bool contains(t::position address) const { return source.contains(address); }

    [[nodiscard]] auto leaf_count() const { return source.leaf_count(); }
};

struct audited_view : borrowed_slots {
    [[nodiscard]] result<number> at(t::position address) const {
        BOOST_TEST(contains(address));
        return source.at(address);
    }

    static result<number> root() { return error::backend_failure; }
};

template <class Cache>
concept cache_lookup = requires(Cache&& cache) { std::forward<Cache>(cache).find(1, {}); };

struct hidden_address {
    number value;

    [[nodiscard]] hidden_address const* operator&() const { return nullptr; }
};

#ifndef WEBCPP_HASH_NO_EXCEPTIONS
struct move_error : std::exception {};

// Moving the optional constructs the payload through its throwing copy.
struct checked_payload {
    bool rejected;

    explicit checked_payload(bool fail) : rejected(fail) {}

    checked_payload(checked_payload const& other) : rejected(other.rejected) {
        if (rejected) {
            throw move_error{};
        }
    }
};

using checked_move = std::optional<checked_payload>;
static_assert(std::is_move_constructible_v<checked_move>);
static_assert(!std::is_nothrow_move_constructible_v<checked_move>);
#endif

// GEN-004, GEN-026, GEN-036, GEN-038. Only the expressions in the concepts are valid.
struct borrowed_policy {
    using commitment_type = number;
    static constexpr bool append_only = true;

    static result<number> empty_root() { return 0U; }

    static result<number> leaf(t::position const& /*unused*/, number value) { return value; }

    static result<number> leaf(t::position&&, number) = delete;

    static result<number> parent(t::position const& /*unused*/, number const& left,
                                 number const& right) {
        return (left * 31U) + right;
    }

    template <class Position, class Left, class Right>
    static result<number> parent(Position&&, Left&&, Right&&) = delete;

    static result<number> unpaired(t::position& pos, number const& left) {
        pos.offset = 0;
        return left;
    }
};

static_assert(t::append_only_policy<borrowed_policy>);
static_assert(t::leaf_hasher<borrowed_policy, t::position, number>);

void borrowed_children() {
    borrowed_policy policy;
    std::array const leaves{1U, 2U, 3U};
    std::array const indices{0U, 1U, 2U};
    t::basic_frontier<number, 2> peaks;
    BOOST_TEST(t::compute_root(leaves, policy, peaks) == 1026U);
    tree partial(4, std::array<t::node_slot<number>, 7>(), t::layout::breadth_first, 3);
    for (std::size_t index = 0; index < leaves.size(); ++index) {
        BOOST_TEST(t::update_leaf(partial, index, leaves[index], policy));
    }
    BOOST_TEST(t::recompute_dirty(partial, policy) == 1026U);
    BOOST_TEST(t::validate_hashes(partial.view(), policy) == true);
    t::basic_proof<number, 3> path;
    BOOST_TEST(t::verify_multiproof(1026U, indices, leaves, 3, path.view(), policy) == true);
    BOOST_TEST(t::make_inclusion_proof(partial.view(), 2, path));
    BOOST_TEST(t::verify_inclusion(1026U, 3U, 2, 3, path.view(), policy) == true);
    path.clear();
    BOOST_TEST(t::make_consistency_proof(leaves, 1, path, policy));
    BOOST_TEST(t::verify_consistency(1U, 1026U, 1, 3, path.view(), policy) == true);
}

struct overloaded_policy {
    using commitment_type = number;
    arithmetic base;

    [[nodiscard]] result<number> leaf(t::position pos, number value) const {
        return base.leaf(pos, value);
    }

    static result<number> unpaired(t::position pos, number value) {
        return arithmetic::unpaired(pos, value);
    }

    [[nodiscard]] result<number> empty_root() const { return base.empty_root(); }

    result<number> parent(t::position pos, number const& left, number const& right) {
        return base.parent(pos, left, right);
    }

    static result<number> parent(t::position /*unused*/, number& left, number& /*right*/) {
        left = 0;
        return error::backend_failure;
    }
};

// GEN-010, GEN-021, GEN-030. A match borrows the stored object from a live cache.
void cache_borrows() {
    using cache_type = t::basic_hash_cache<hidden_address, 1>;
    static_assert(cache_lookup<cache_type&> && cache_lookup<cache_type const&>);
    static_assert(!cache_lookup<cache_type>);
    static_assert(!cache_lookup<cache_type const>);
    cache_type cache;
    BOOST_TEST(cache.insert_or_assign(1, {}, hidden_address{42}));
    auto const* value = std::as_const(cache).find(1, {});
    BOOST_TEST(value && value->value == 42U);

#ifndef WEBCPP_HASH_NO_EXCEPTIONS
    for (bool const replace : {false, true}) {
        t::basic_hash_cache<checked_move, 2> entries;
        BOOST_TEST(entries.insert_or_assign(1, {}, checked_move(false)));
        if (replace) {
            BOOST_TEST(entries.insert_or_assign(2, {}, checked_move(false)));
        }
        try {
            auto const outcome = entries.insert_or_assign(2, {}, checked_move(true));
            BOOST_TEST(!outcome);
        } catch (move_error const&) {
            BOOST_TEST_EQ(entries.size(), 1U);
            BOOST_TEST(entries.find(1, {}));
            BOOST_TEST(!entries.find(2, {}));
        }
        BOOST_TEST(entries.insert_or_assign(2, {}, checked_move(false)));
        BOOST_TEST_EQ(entries.size(), 2U);
    }
#endif
}

// GEN-026. A failed carry cannot allow a mutable overload to edit the old peak.
void read_only_carry() {
    t::basic_frontier<number, 2> peaks;
    overloaded_policy policy;
    BOOST_TEST(peaks.append(7U, policy));
    policy.base.fail_at = 1;
    BOOST_TEST(peaks.append(2U, policy).error() == error::backend_failure);
    BOOST_TEST(peaks.root(policy) == 7U);
    BOOST_TEST(peaks.append(2U, policy));
    BOOST_TEST(peaks.root(policy) == 219U);
}

struct failing_store : borrowed_slots {
    unsigned& reads;
    unsigned fail_at = 1;

    [[nodiscard]] auto root() const { return source.root(); }

    [[nodiscard]] result<number> at(t::position address) const {
        if (++reads == fail_at) {
            return error::backend_failure;
        }
        return source.at(address);
    }
};

struct indexed_view : borrowed_slots {
    number advertised;
    unsigned& root_reads;

    [[nodiscard]] result<number> at(t::position address) const {
        if (address == shape().root()) {
            ++root_reads;
        }
        return source.at(address);
    }

    [[nodiscard]] result<number> root() const { return advertised; }
};

// GEN-018, GEN-048. A separate root index can lag behind the slots.
void external_roots() {
    arithmetic p;
    for (auto const count : {1U, 4U}) {
        tree snapshot(count);
        unsigned reads = 0;
        auto const expected = count == 1 ? 1U : (33U * 31U) + 97U;
        indexed_view external{{snapshot.view()}, expected, reads};
        BOOST_TEST(t::validate_hashes(external, p).error() == error::invalid_parameters);
        for (number i = 0; i < count; ++i) {
            BOOST_TEST(t::update_leaf(snapshot, i, i + 1, p));
        }
        BOOST_TEST(t::recompute_dirty(snapshot, p) == expected);
        reads = 0;
        BOOST_TEST(t::validate_hashes(external, p) == true);
        BOOST_TEST_EQ(reads, 1U);
        external.advertised = 0;
        reads = 0;
        BOOST_TEST(t::validate_hashes(external, p) == false);
        BOOST_TEST_EQ(reads, 1U);
    }
}

void missing_slots(tree& incomplete, arithmetic& p) {
    t::basic_proof<number, 2> path;
    tree const invalid(3);
    BOOST_TEST(t::validate_hashes(invalid.view(), p).error() == error::invalid_parameters);
    BOOST_TEST(t::make_multiproof(invalid.view(), std::array{0U}, path).error() ==
               error::invalid_parameters);
    for (auto const index : {0U, 1U}) {
        incomplete.clear();
        BOOST_TEST(t::update_leaf(incomplete, index, 1U, p));
        BOOST_TEST(t::recompute_dirty(incomplete, p).error() == error::invalid_parameters);
        BOOST_TEST(!incomplete.root());
        BOOST_TEST(incomplete.replace({1, 0}, 32U));
        BOOST_TEST(t::validate_hashes(incomplete.view(), p).error() == error::invalid_parameters);
        BOOST_TEST(t::make_multiproof(incomplete.view(), std::array{index}, path).error() ==
                   error::invalid_parameters);
    }
    tree const absent(2);
    BOOST_TEST(t::compare_roots(incomplete.view(), absent.view()).error() ==
               error::invalid_parameters);
}

// GEN-018, GEN-048. A failed external read ends validation immediately.
void storage_failures() {
    arithmetic p;
    tree incomplete(2);
    unsigned reads = 0;
    BOOST_TEST(t::validate_hashes(failing_store{{incomplete.view()}, reads}, p).error() ==
               error::backend_failure);
    BOOST_TEST_EQ(reads, 1U);
    BOOST_TEST_EQ(p.calls, 0);

    tree complete(4);
    for (number i = 0; i < 4; ++i) {
        BOOST_TEST(t::update_leaf(complete, i, i + 1, p));
    }
    BOOST_TEST(t::recompute_dirty(complete, p));
    reads = 0;
    BOOST_TEST(t::validate_hashes(failing_store{{complete.view()}, reads, 0}, p) == true);
    auto const total_reads = reads;
    BOOST_TEST(total_reads >= 7U);
    for (unsigned failure = 1; failure <= total_reads; ++failure) {
        reads = 0;
        failing_store const external{{complete.view()}, reads, failure};
        BOOST_TEST(t::validate_hashes(external, p).error() == error::backend_failure);
        BOOST_TEST_EQ(reads, failure);
    }

    missing_slots(incomplete, p);
}

// GEN-026, GEN-034. Failed leaf hashing and finalization must leave earlier values usable.
void policy_failures() {
    arithmetic p;
    std::array const values{1U, 2U, 3U};
    tree snapshot(4, std::array<t::node_slot<number>, 7>(), t::layout::breadth_first, 3);
    t::basic_frontier<number, 3> peaks;
    for (auto const value : values) {
        BOOST_TEST(t::update_leaf(snapshot, value - 1, value, p));
        BOOST_TEST(peaks.append(value, p));
    }
    auto const expected = (33U * 31U) + 3U;
    BOOST_TEST(t::recompute_dirty(snapshot, p) == expected);
    p.reject_leaf = true;
    BOOST_TEST(t::update_leaf(snapshot, 0, 9U, p).error() == error::backend_failure);
    BOOST_TEST(snapshot.root() == expected);
    BOOST_TEST(peaks.append(4U, p).error() == error::backend_failure);
    BOOST_TEST_EQ(peaks.size(), 3U);
    p.fail_at = p.calls + 1;
    BOOST_TEST(peaks.root(p).error() == error::backend_failure);
    BOOST_TEST(t::validate_frontier(peaks));
    BOOST_TEST(peaks.root(p) == expected);
    p.reject_leaf = false;
    auto const original = snapshot;
    BOOST_TEST(t::update_leaf(snapshot, 2, 9U, p));
    BOOST_TEST(t::recompute_dirty(snapshot, p) == expected + 6U);
    unsigned visited = 0;
    auto const walk =
        t::diff(original.view(), snapshot.view(), [&](t::position pos) -> result<bool> {
            BOOST_TEST((pos == t::position{0, 2}));
            ++visited;
            return true;
        });
    BOOST_TEST(walk && *walk);
    BOOST_TEST_EQ(visited, 1U);
}

// GEN-037, GEN-044, GEN-048. A mismatch is distinct from an unusable proof.
void proof_failures() {
    arithmetic p;
    t::basic_proof<number, 0> none;
    t::basic_proof<number, 3> path;
    BOOST_TEST(t::verify_consistency(1, 2, 0, 2, none.view(), p) == false);
    p.reject_empty = true;
    BOOST_TEST(t::verify_consistency(0, 2, 0, 2, none.view(), p).error() == error::backend_failure);
    p.reject_empty = false;
    BOOST_TEST(path.push({{0, 1}, 2}));
    BOOST_TEST(t::verify_consistency(1, 33, 1, 2, path.view(), p) == true);
    BOOST_TEST(t::extract_proof(0, 2, path.view(), none).error() == error::invalid_output_size);
    BOOST_TEST(path.push({{0, 1}, 3}));
    BOOST_TEST(t::verify_consistency(1, 33, 1, 2, path.view(), p).error() ==
               error::invalid_parameters);
    t::basic_proof<number, 2> extracted;
    BOOST_TEST(t::extract_proof(0, 2, path.view(), extracted).error() == error::invalid_parameters);

    std::array const group{1U, 2U, 3U, 4U};
    auto const expected = (33U * 31U) + 97U;
    for (int fail = 1; fail <= 3; ++fail) {
        p.calls = 0;
        p.fail_at = fail;
        BOOST_TEST(t::verify_range_proof(expected, 0, 0, 4, group, none.view(), p).error() ==
                   error::backend_failure);
        BOOST_TEST_EQ(p.calls, fail);
    }
    p.fail_at = -1;
    BOOST_TEST(t::verify_range_proof(expected, 0, 0, 4, group, none.view(), p) == true);
    BOOST_TEST(t::verify_range_proof(expected + 1, 0, 0, 4, group, none.view(), p) == false);
}

void consistency_errors(std::array<number, 9> const& leaves, t::basic_proof<number, 0>& full,
                        t::basic_proof<number, 8>& path, arithmetic& p) {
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
}

void missing_roots(tree const& partial, arithmetic& p) {
    tree missing(4);
    BOOST_TEST(!t::compare_roots(partial.view(), missing.view()));
    BOOST_TEST(!t::compare_roots(missing.view(), missing.view()));
    BOOST_TEST(!t::find_first_difference(missing.view(), missing.view()));
    tree const other(4);
    BOOST_TEST(!t::copy_changed_nodes(missing, other.view(), p));
}

void verification_errors() {
    arithmetic p;
    tree partial(4, std::array<t::node_slot<number>, 7>(), t::layout::breadth_first, 3);
    for (number i = 0; i < 3; ++i) {
        BOOST_TEST(t::update_leaf(partial, i, i, p));
    }
    BOOST_TEST(t::recompute_dirty(partial, p));
    BOOST_TEST(t::validate_hashes(audited_view{{partial.view()}}, p).error() ==
               error::backend_failure);
    t::basic_proof<number, 0> full;
    t::basic_proof<number, 8> path;
    std::array<number, 9> const leaves{1, 2, 3, 4, 5, 6, 7, 8, 9};
    consistency_errors(leaves, full, path, p);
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
    missing_roots(partial, p);
}

void invalid_coordinates(t::topology const& shape, std::size_t limit) {
    BOOST_TEST(std::ranges::empty(shape.children({0, 1})));
    for (auto const point : {
             t::position{.height = 0, .offset = 4},
             t::position{.height = 1, .offset = 2},
             t::position{.height = limit, .offset = 0},
         }) {
        BOOST_TEST(!shape.contains(point));
        BOOST_TEST(std::ranges::empty(shape.subtree(point)));
        BOOST_TEST(std::ranges::empty(shape.children(point)));
        BOOST_TEST(std::ranges::empty(shape.path_steps(point)));
    }
}

void invalid_views(t::topology const& shape) {
    std::array<t::node_slot<number>, 7> slots{};
    using view = t::hash_tree_view<number>;
    view const full(shape, slots);
    BOOST_TEST(full.valid() && full.leaf_count() == 4);
    for (auto const invalid : {
             view(shape, slots, t::layout::inorder, 2),
             view(shape, slots, t::layout::breadth_first, 5),
             view(shape, std::span(slots).first(6)),
         }) {
        BOOST_TEST(!invalid.valid());
        BOOST_TEST(std::ranges::empty(invalid.leaves()));
        BOOST_TEST(!invalid.contains({0, 0}));
        BOOST_TEST(invalid.root().error() == error::invalid_parameters);
    }
}

// GEN-013, GEN-020, GEN-022. Invalid coordinates must not start a walk.
void invalid_geometry() {
    auto const limit = std::numeric_limits<std::size_t>::max();
    auto const largest = std::bit_floor(limit);
    BOOST_TEST(t::storage_size(largest) == limit);
    BOOST_TEST(t::storage_size(largest + 1).error() == error::invalid_parameters);
    t::topology const wide(largest);
    t::position const last{.height = 0, .offset = largest - 1};
    for (auto const order : {t::layout::inorder, t::layout::breadth_first}) {
        BOOST_TEST_EQ(wide.index(last, order), limit - 1);
    }
    for (auto const count : std::array<std::size_t, 3>{0, 3, limit}) {
        t::topology const shape(count);
        BOOST_TEST(!t::validate_shape(shape));
        BOOST_TEST_EQ(shape.height(), 0U);
        BOOST_TEST(std::ranges::empty(shape.levels()));
        BOOST_TEST(std::ranges::empty(shape.breadth_first()));
        BOOST_TEST(std::ranges::empty(shape.preorder()));
        BOOST_TEST(std::ranges::empty(shape.inorder()));
        BOOST_TEST(std::ranges::empty(shape.postorder()));
    }

    t::topology const shape(4);
    invalid_coordinates(shape, limit);
    invalid_views(shape);
}

// GEN-017, GEN-041. The last branch of a five-leaf tree has just one real leaf.
void partial_branch() {
    arithmetic policy;
    for (auto const order : {t::layout::inorder, t::layout::breadth_first}) {
        t::basic_hash_tree<number, std::array<t::node_slot<number>, 15>> snapshot(
            8, std::array<t::node_slot<number>, 15>(), order, 5);
        for (number i = 0; i < 5; ++i) {
            BOOST_TEST(t::update_leaf(snapshot, i, i + 1, policy));
        }
        auto const expected = (((33U * 31) + 97) * 31) + 5;
        BOOST_TEST(t::recompute_dirty(snapshot, policy) == expected);
        snapshot.invalidate_path({.height = 0, .offset = 5});
        BOOST_TEST(snapshot.root() == expected);
        BOOST_TEST(snapshot.recompute({0, 5}, policy).error() == error::invalid_parameters);
        BOOST_TEST(snapshot.invalidate_subtree({2, 1}));
        BOOST_TEST_EQ(std::ranges::distance(snapshot.dirty_nodes()), 3);
        BOOST_TEST(t::recompute_dirty(snapshot, policy) == expected);
        BOOST_TEST(snapshot.prune({2, 1}));
        BOOST_TEST_EQ(snapshot.size(), 9U);
        BOOST_TEST(!snapshot.view().at({0, 4}));
        BOOST_TEST(snapshot.view().at({2, 1}) == 5U);
        BOOST_TEST(snapshot.root() == expected);
    }
}

// GEN-030, GEN-031. Misses do not evict or release reserved slots.
void cache_reservations() {
    t::basic_hash_cache<number, 1> store;
    BOOST_TEST(store.insert_or_assign(1, {}, 7));
    store.invalidate(2, {});
    store.erase(1, {.height = 0, .offset = 1});
    auto const* retained = store.find(1, {});
    BOOST_TEST(retained && *retained == 7);
    store.invalidate(1, {});
    store.invalidate(1, {});
    BOOST_TEST_EQ(store.size(), 1U);
    BOOST_TEST(!store.find(1, {}));
    BOOST_TEST(store.insert_or_assign(2, {}, 8).error() == error::invalid_output_size);
    BOOST_TEST(store.insert_or_assign(1, {}, 9));
    auto const* refreshed = store.find(1, {});
    BOOST_TEST(refreshed && *refreshed == 9);
    store.erase(1, {});
    store.erase(1, {});
    BOOST_TEST(store.empty());
    BOOST_TEST(store.insert_or_assign(2, {}, 8));
}

// GEN-022, GEN-039, BT2-018. Reject impossible extents before reading a witness.
void proof_bounds() {
    arithmetic policy;
    t::basic_proof<number, 3> path;
    std::array const values{1U, 2U};
    tree const snapshot(4);
    tree const malformed(3);
    auto const limit = std::numeric_limits<std::size_t>::max();
    auto const width = std::size_t{std::numeric_limits<std::size_t>::digits};
    BOOST_TEST(t::make_range_proof(malformed.view(), 0, 0, 2, path).error() ==
               error::invalid_parameters);
    for (auto const height : std::array<std::size_t, 4>{2, 3, width, limit}) {
        BOOST_TEST(t::make_range_proof(snapshot.view(), height, 0, 2, path).error() ==
                   error::invalid_parameters);
        BOOST_TEST(t::verify_range_proof(0, height, 0, 4, values, path.view(), policy).error() ==
                   error::invalid_parameters);
    }
    for (auto const start : std::array<std::size_t, 3>{1, 4, limit - 1}) {
        BOOST_TEST(t::make_range_proof(snapshot.view(), 0, start, 2, path).error() ==
                   error::invalid_parameters);
        BOOST_TEST(t::verify_range_proof(0, 0, start, 4, values, path.view(), policy).error() ==
                   error::invalid_parameters);
    }
    for (auto const count : std::array<std::size_t, 3>{0, std::bit_floor(limit) + 1, limit}) {
        BOOST_TEST(
            t::verify_multiproof(0, std::array{0U}, std::array{1U}, count, path.view(), policy)
                .error() == error::invalid_parameters);
    }
    for (auto const target : {-1, 4}) {
        BOOST_TEST(t::make_multiproof(snapshot.view(), std::array{target}, path).error() ==
                   error::invalid_parameters);
        BOOST_TEST(
            t::verify_multiproof(0, std::array{target}, std::array{1U}, 4, path.view(), policy)
                .error() == error::invalid_parameters);
    }
    BOOST_TEST_EQ(policy.calls, 0);
}

struct limited_destination {
    tree storage;
    unsigned writes = 0;
    unsigned reject = 0;

    [[nodiscard]] auto view() const { return storage.view(); }

    [[nodiscard]] auto root() const { return storage.root(); }

    auto recompute(t::position point, arithmetic& policy) {
        return storage.recompute(point, policy);
    }

    result<void> replace(t::position point, number value) {
        if (++writes == reject) {
            return error::invalid_output_size;
        }
        return storage.replace(point, value);
    }
};

void snapshot_read_attempt(tree const& original, tree const& newer, unsigned failure,
                           arithmetic& policy) {
    unsigned reads = 0;
    limited_destination candidate{.storage = original};
    policy.calls = 0;
    auto const copied =
        t::copy_changed_nodes(candidate, failing_store{{newer.view()}, reads, failure}, policy);
    if (failure != 0) {
        BOOST_TEST(copied.error() == error::backend_failure);
        BOOST_TEST_EQ(reads, failure);
        BOOST_TEST_EQ(candidate.writes, failure == 3 ? 1U : 0U);
        BOOST_TEST_EQ(policy.calls, 0);
        if (failure == 3) {
            BOOST_TEST(!candidate.root());
        }
    } else {
        BOOST_TEST(copied == 97U);
        BOOST_TEST_EQ(reads, 3U);
        BOOST_TEST_EQ(candidate.writes, 2U);
        BOOST_TEST_EQ(policy.calls, 1);
        reads = 0;
        BOOST_TEST(t::copy_changed_nodes(candidate, failing_store{{newer.view()}, reads, 0},
                                         policy) == 97U);
        BOOST_TEST_EQ(reads, 1U);
        BOOST_TEST_EQ(candidate.writes, 2U);
        BOOST_TEST_EQ(policy.calls, 1);
    }
}

// GEN-035, GEN-048. One source lookup per position, including changed leaves.
void snapshot_reads() {
    arithmetic policy;
    tree original(2);
    tree newer(2);
    BOOST_TEST(original.replace({0, 0}, 1U));
    BOOST_TEST(original.replace({0, 1}, 2U));
    BOOST_TEST(newer.replace({0, 0}, 3U));
    BOOST_TEST(newer.replace({0, 1}, 4U));
    BOOST_TEST(t::recompute_dirty(original, policy) == 33U);
    BOOST_TEST(t::recompute_dirty(newer, policy) == 97U);
    for (unsigned const failure : {1U, 2U, 3U, 0U}) {
        snapshot_read_attempt(original, newer, failure, policy);
    }
    for (unsigned const failure : {1U, 2U}) {
        unsigned reads = 0;
        limited_destination candidate{.storage = original, .reject = failure};
        policy.calls = 0;
        auto const copied =
            t::copy_changed_nodes(candidate, failing_store{{newer.view()}, reads, 0}, policy);
        BOOST_TEST(copied.error() == error::invalid_output_size);
        BOOST_TEST_EQ(candidate.writes, failure);
        BOOST_TEST_EQ(reads, 1U + failure);
        BOOST_TEST_EQ(policy.calls, 0);
        if (failure == 2) {
            BOOST_TEST(!candidate.root());
        }
    }
    BOOST_TEST(original.root() == 33U && newer.root() == 97U);
}

// GEN-022, GEN-035, GEN-038. Maximum depth without allocating the leaves.
namespace deep_tree {
constexpr std::size_t levels = std::numeric_limits<std::size_t>::digits - 1;
constexpr std::size_t extent = std::size_t{1} << levels;
using value = std::array<unsigned char, 512>;

struct wide_policy {
    using commitment_type = value;
    unsigned calls{};

    result<value> parent(t::position point, value const& left, value const& right) {
        ++calls;
        BOOST_TEST_EQ(point.height, calls);
        BOOST_TEST_EQ(point.offset, (extent - 1) >> point.height);
        BOOST_TEST(left == value{});
        return right;
    }

    static result<value> unpaired(t::position /*unused*/, value const& entry) { return entry; }

    static result<value> empty_root() { return value{}; }
};

struct virtual_snapshot {
    unsigned& reads;
    unsigned char marker;

    static constexpr bool valid() { return true; }

    static constexpr std::size_t leaf_count() { return extent; }

    static constexpr t::topology shape() { return t::topology(extent); }

    static constexpr bool contains(t::position point) { return shape().contains(point); }

    [[nodiscard]] result<value> at(t::position point) const {
        ++reads;
        if (point.offset == ((extent - 1) >> point.height)) {
            return value{marker};
        }
        return value{};
    }
};

void maximum_depth() {
    unsigned old_reads = 0;
    unsigned new_reads = 0;
    virtual_snapshot const original{.reads = old_reads, .marker = 0};
    virtual_snapshot const updated{.reads = new_reads, .marker = 1};
    auto const difference = t::find_first_difference(original, updated);
    if (!BOOST_TEST(difference && *difference)) {
        return;
    }
    BOOST_TEST_EQ((*difference)->offset, extent - 1);
    BOOST_TEST_EQ(old_reads, (2 * levels) + 1);
    BOOST_TEST_EQ(new_reads, old_reads);
    new_reads = 0;
    std::array const targets{extent - 1};
    std::array<value, 1> const values{value{1}};
    t::basic_proof<value, levels> proof;
    if (!BOOST_TEST(t::make_multiproof(updated, targets, proof))) {
        return;
    }
    BOOST_TEST_EQ(proof.size(), levels);
    BOOST_TEST_EQ(new_reads, levels);
    wide_policy policy;
    BOOST_TEST(t::verify_multiproof(value{1}, targets, values, extent, proof.view(), policy) ==
               true);
    BOOST_TEST_EQ(policy.calls, levels);
}
}  // namespace deep_tree

}  // namespace

int main() {
    deep_tree::maximum_depth();
    invalid_geometry();
    partial_branch();
    cache_reservations();
    proof_bounds();
    snapshot_reads();
    cache_borrows();
    read_only_carry();
    borrowed_children();
    external_workspace();
    storage_failures();
    external_roots();
    policy_failures();
    proof_failures();
    verification_errors();
    branches();
    properties();
    limits();
    stream();
    geometry();
    changes();
    proofs();
    transformations();
    consistency();
    return boost::report_errors();
}
