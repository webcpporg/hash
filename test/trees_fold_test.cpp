// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// GEN-003, GEN-004, GEN-005, GEN-015, GEN-018, GEN-019, GEN-026
#include <webcpp/hash/trees/fold.hpp>

#include <webcpp/hash/error.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <utility>

namespace {

namespace trees = webcpp::hash::trees;
using boost::system::result;
using webcpp::hash::error;

struct address {
    explicit address(std::size_t node_id) : id(node_id) {}

    std::size_t id;
    bool operator==(address const&) const = default;
};

struct number {
    explicit number(std::uint32_t leaf_id) : value(leaf_id) {}

    number(number const&) = delete;
    number& operator=(number const&) = delete;
    number(number&&) = default;
    number& operator=(number&&) = default;
    ~number() = default;
    std::uint32_t value;
};

using frame = trees::fold_frame<address, number, 3>;
using workspace = std::array<frame, 3>;
using lookup_result = result<std::optional<address>>;

struct lookup {
    std::size_t calls{};

    lookup_result operator()(address node, std::size_t ordinal) {
        ++calls;
        if (node.id == 0 && ordinal < 3) {
            return std::optional{address(ordinal + 1)};
        }
        if (node.id == 2 && ordinal < 2) {
            return std::optional{address(ordinal + 4)};
        }
        return std::optional<address>{};
    }
};

struct combine {
    result<number> operator()(address node, auto children) const {
        static_assert(std::ranges::sized_range<decltype(children)>);
        static_assert(std::ranges::random_access_range<decltype(children)>);
        static_assert(
            std::same_as<std::ranges::range_reference_t<decltype(children)>, number const&>);
        auto total = static_cast<std::uint32_t>(node.id);
        for (auto const& child : children) {
            total = (10 * total) + child.value;
        }
        return number(total);
    }
};

struct sink {
    std::array<std::size_t, 6> order{};
    std::size_t count{};

    result<void> operator()(address node, number const& /*value*/) {
        if (count >= order.size()) {
            return error::invalid_output_size;
        }
        order[count++] = node.id;
        return {};
    }
};

template <class Lookup, class Combine, class Sink, class Space>
concept can_fold = requires(Lookup children, Combine reduction, Sink output, Space& scratch) {
    {
        trees::fold_hashes(address(0), children, reduction, output, scratch)
    } -> std::same_as<result<number>>;
};

// The caller must never hand out a writable reference to the stack cursor.
using unsafe_lookup = lookup_result (*)(address, std::size_t&);
static_assert(!trees::tree_child_lookup<unsafe_lookup, address>);
static_assert(trees::tree_child_lookup<lookup, address>);
static_assert(!trees::tree_child_lookup<lookup const, address>);
static_assert(!trees::tree_child_lookup<lookup, std::size_t>);
static_assert(!trees::tree_child_lookup<combine, address>);
static_assert(std::same_as<frame::commitment_type, number>);
static_assert(frame::max_arity == 3);
static_assert(can_fold<lookup, combine, sink, workspace>);
static_assert(!can_fold<sink, combine, sink, workspace>);
static_assert(!can_fold<lookup, sink, sink, workspace>);
static_assert(!can_fold<lookup, combine, lookup, workspace>);
static_assert(!can_fold<lookup, combine, sink, workspace const>);
static_assert(!can_fold<lookup, combine, sink, std::array<number, 4>>);

void ordered_fold() {
    workspace scratch{};
    lookup children;
    sink output;
    auto root = trees::fold_hashes(address(0), children, combine(), output, scratch);
    if (!BOOST_TEST(root.has_value())) {
        return;
    }
    BOOST_TEST_EQ(root->value, 2553U);
    BOOST_TEST_EQ(children.calls, 11U);
    BOOST_TEST_EQ(output.count, 6U);
    BOOST_TEST((output.order == std::array<std::size_t, 6>{1, 4, 5, 2, 3, 0}));
    auto child = trees::fold_hashes(address(2), lookup(), combine(), sink(), scratch);
    BOOST_TEST(child && child->value == 245);
}

void bounded_fold() {
    workspace scratch{};
    auto short_path = std::span(scratch).first(2);
    auto no_space = short_path.first(0);
    auto const empty = trees::fold_hashes(address(1), lookup(), combine(), sink(), no_space);
    BOOST_TEST(empty.error() == error::invalid_output_size);
    auto const deep = trees::fold_hashes(address(0), lookup(), combine(), sink(), short_path);
    BOOST_TEST(deep.error() == error::invalid_output_size);

    std::array<trees::fold_frame<address, number>, 3> binary{};
    auto const wide = trees::fold_hashes(address(0), lookup(), combine(), sink(), binary);
    BOOST_TEST(wide.error() == error::invalid_output_size);

    auto const cycle = [](address node, std::size_t) -> lookup_result {
        return std::optional{address(1 - node.id)};
    };
    auto const cyclic = trees::fold_hashes(address(0), cycle, combine(), sink(), scratch);
    BOOST_TEST(cyclic.error() == error::invalid_parameters);
}

void failed_fold() {
    workspace scratch{};
    sink output;
    auto const dangling = [](address, std::size_t) -> lookup_result {
        return error::invalid_parameters;
    };
    auto const missing = trees::fold_hashes(address(0), dangling, combine(), output, scratch);
    BOOST_TEST(missing.error() == error::invalid_parameters);
    BOOST_TEST_EQ(output.count, 0U);
    auto const fail_parent = [](address node, auto children) -> result<number> {
        if (node.id == 2) {
            return error::backend_failure;
        }
        return combine()(node, children);
    };
    auto const parent = trees::fold_hashes(address(0), lookup(), fail_parent, output, scratch);
    BOOST_TEST(parent.error() == error::backend_failure);
    BOOST_TEST_EQ(output.count, 3U);
    auto const fail_write = [](address, number const&) -> result<void> {
        return error::input_too_long;
    };
    lookup children;
    auto const write = trees::fold_hashes(address(0), children, combine(), fail_write, scratch);
    BOOST_TEST(write.error() == error::input_too_long);
    BOOST_TEST_EQ(children.calls, 2U);

    auto retry = trees::fold_hashes(address(0), lookup(), combine(), sink(), scratch);
    BOOST_TEST(retry && retry->value == 2553);
}

}  // namespace

int main() {
    ordered_fold();
    bounded_fold();
    failed_fold();
    return boost::report_errors();
}
