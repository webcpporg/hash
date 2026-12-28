// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Incremental reduction using one slot per height. */
#ifndef WEBCPP_HASH_TREES_FRONTIER_HPP
#define WEBCPP_HASH_TREES_FRONTIER_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/error.hpp>
#include <webcpp/hash/trees/concepts.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <functional>
#include <iterator>
#include <limits>
#include <optional>
#include <ranges>
#include <type_traits>
#include <utility>

namespace webcpp::hash::trees {
/** Binary carries over preallocated storage.

    A failed carry leaves all peaks unchanged.
    @tparam Commitment One copyable authenticated value.
    @tparam Levels Number of slots, one per bit of the count. */
template <class Commitment, std::size_t Levels>
class basic_frontier {
    static_assert(Levels <= std::numeric_limits<std::size_t>::digits);
    std::array<std::optional<Commitment>, Levels> peaks_{};
    std::size_t count_ = 0;

public:
    /** Counts accepted leaves.
        @return The current extent. */
    [[nodiscard]] constexpr std::size_t size() const noexcept { return count_; }

    /** Checks for the initial state.
        @return True before the first insertion. */
    [[nodiscard]] constexpr bool empty() const noexcept { return count_ == 0; }

    /** Maximum supported count.
        @return All low bits set through the last available row. */
    [[nodiscard]] static constexpr std::size_t capacity() noexcept {
        if constexpr (Levels == std::numeric_limits<std::size_t>::digits) {
            return std::numeric_limits<std::size_t>::max();
        } else {
            return (std::size_t{1} << Levels) - 1;
        }
    }

    /** Borrows a slot until the next mutation.
        @param row_index Height below Levels.
        @return A value exactly when the corresponding count bit is set. */
    [[nodiscard]] constexpr std::optional<Commitment> const& peak(
        std::size_t row_index) const& noexcept {
        return peaks_[row_index];
    }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto peak(std::size_t) const&& = delete;

    /** Traverses occupied peaks from highest to lowest.
        @return A view borrowing this frontier until mutation. */
    [[nodiscard]] auto roots() const& {
        return peaks_ | std::views::reverse |
               std::views::filter([](auto const& node_slot) { return node_slot.has_value(); }) |
               std::views::transform(
                   [](auto const& node_slot) -> Commitment const& { return *node_slot; });
    }

    /** Prevents a dangling borrow from a temporary. */
    [[nodiscard]] auto roots() const&& = delete;

    /** Releases all peaks and resets the count. */
    void clear() {
        for (auto& peak_slot : peaks_) {
            peak_slot.reset();
        }
        count_ = 0;
    }

    /** Inserts a leaf, combining equal-sized trees from right to left.
        @tparam Input Projected leaf type.
        @tparam Policy Leaf and ordered parent operations.
        @param leaf_input Value consumed once.
        @param tree_policy Policy used for this entire stream.
        @return Success or the first capacity or policy error. */
    template <class Input, class Policy>
        requires leaf_hasher<Policy, position, Input> && binary_parent_hasher<Policy> &&
                 std::same_as<Commitment, commitment_t<Policy>>
    [[nodiscard]] boost::system::result<void> append(Input&& leaf_input, Policy& tree_policy) {
        if (count_ == capacity()) {
            return Levels == std::numeric_limits<std::size_t>::digits ? error::input_too_long
                                                                      : error::invalid_output_size;
        }
        position const leaf_position{.height = 0, .offset = count_};
        auto leaf_result = tree_policy.leaf(leaf_position, std::forward<Input>(leaf_input));
        if (!leaf_result) {
            return leaf_result.error();
        }
        Commitment carry_value = std::move(*leaf_result);
        std::size_t row_index = 0;
        while (auto const& current_peak = peaks_[row_index]) {
            auto next_value = detail::combine_pair(
                tree_policy, position{.height = row_index + 1, .offset = count_ >> (row_index + 1)},
                *current_peak, carry_value);
            if (!next_value) {
                return next_value.error();
            }
            carry_value = std::move(*next_value);
            ++row_index;
        }
        peaks_[row_index].emplace(std::move(carry_value));
        for (std::size_t low_row = 0; low_row < row_index; ++low_row) {
            peaks_[low_row].reset();
        }
        ++count_;
        return {};
    }

    /** Finalizes on a private right edge.

        Further insertions remain possible.
        @tparam Policy The policy used for insertion.
        @param tree_policy Defines missing children and ordered parents.
        @return The complete commitment or the first policy error. */
    template <ordered_policy Policy>
        requires std::same_as<Commitment, commitment_t<Policy>>
    [[nodiscard]] boost::system::result<Commitment> root(Policy& tree_policy) const {
        if (empty()) {
            return tree_policy.empty_root();
        }
        std::size_t current_row = std::countr_zero(count_);
        auto const& first_peak = peaks_[current_row];
        if (!first_peak) {
            return error::invalid_state;
        }
        Commitment right_value = *first_peak;
        auto right_index = count_ >> current_row;
        --right_index;
        while (right_index != 0) {
            position const parent_position{.height = current_row + 1, .offset = right_index / 2};
            auto const& left_peak = peaks_[current_row];
            auto const combine_row = [&] -> boost::system::result<Commitment> {
                if ((right_index & 1U) == 0) {
                    return detail::combine_single(tree_policy, parent_position, right_value);
                }
                if (!left_peak) {
                    return error::invalid_state;
                }
                return detail::combine_pair(tree_policy, parent_position, *left_peak, right_value);
            };
            auto next_value = combine_row();
            if (!next_value) {
                return next_value.error();
            }
            right_value = std::move(*next_value);
            right_index /= 2;
            ++current_row;
        }
        return right_value;
    }
};

/** Checks the relationship between count bits and peaks.
    @tparam Commitment Stored value.
    @tparam Levels Available rows.
    @param work_space Frontier to inspect.
    @return True when occupancy matches the count. */
template <class Commitment, std::size_t Levels>
[[nodiscard]] bool validate_frontier(basic_frontier<Commitment, Levels> const& work_space) {
    for (std::size_t row_index = 0; row_index < Levels; ++row_index) {
        if (work_space.peak(row_index).has_value() != bool((work_space.size() >> row_index) & 1U)) {
            return false;
        }
    }
    return true;
}

namespace detail {
/** Consumes the cursor once. Project and append before advancing a proxy input. */
template <class Workspace, class Iterator, class Sentinel, class Policy, class Projection>
[[nodiscard]] boost::system::result<void> append_sequence(Workspace& work_space,
                                                          Iterator& input_first,
                                                          Sentinel const& input_last,
                                                          Policy& tree_policy,
                                                          Projection& leaf_projection) {
    for (; input_first != input_last; ++input_first) {
        auto const step_result =
            work_space.append(std::invoke(leaf_projection, *input_first), tree_policy);
        if (!step_result) {
            return step_result.error();
        }
    }
    return {};
}
}  // namespace detail

/** Appends a single-pass sequence, keeping the successful prefix on failure.
    @tparam Workspace Carry storage.
    @tparam Range Input sequence.
    @tparam Policy Leaf and parent operations.
    @tparam Projection Mapping from elements to leaves.
    @param work_space Destination.
    @param leaf_range Sequence consumed in order.
    @param tree_policy Policy for every insertion.
    @param leaf_projection Invoked once per element.
    @return Success or the first insertion error. */
template <class Workspace, std::ranges::input_range Range, class Policy,
          class Projection = std::identity>
    requires leaf_hasher<
                 Policy, position,
                 std::invoke_result_t<Projection&, std::ranges::range_reference_t<Range>>> &&
             binary_parent_hasher<Policy>
[[nodiscard]] boost::system::result<void> append_range(Workspace& work_space, Range&& leaf_range,
                                                       Policy& tree_policy,
                                                       Projection leaf_projection = {}) {
    auto input_first = std::ranges::begin(leaf_range);
    return detail::append_sequence(work_space, input_first, std::ranges::end(leaf_range),
                                   tree_policy, leaf_projection);
}

/** Rebuilds a forest.

    Inspect the workspace's roots on success.
    @tparam Range Single-pass sequence.
    @tparam Policy Leaf and parent operations.
    @tparam Workspace Resettable frontier.
    @tparam Projection Mapping to leaf input.
    @param leaf_range The ordered sequence.
    @param tree_policy Operations used on every carry.
    @param work_space Receives the forest.
    @param leaf_projection Applied once per element.
    @return Success or an insertion error. */
template <std::ranges::input_range Range, class Policy, class Workspace,
          class Projection = std::identity>
    requires leaf_hasher<
                 Policy, position,
                 std::invoke_result_t<Projection&, std::ranges::range_reference_t<Range>>> &&
             binary_parent_hasher<Policy>
[[nodiscard]] boost::system::result<void> compute_roots(Range&& leaf_range, Policy& tree_policy,
                                                        Workspace& work_space,
                                                        Projection leaf_projection = {}) {
    work_space.clear();
    return append_range(work_space, std::forward<Range>(leaf_range), tree_policy,
                        std::move(leaf_projection));
}

/** Reduces a single pass without storing the input.
    @tparam Range Ordered sequence.
    @tparam Policy Operations including missing children.
    @tparam Workspace Resettable frontier.
    @tparam Projection Mapping to leaf input.
    @param leaf_range Source of leaves disjoint from the workspace.
    @param tree_policy Provides commitment operations.
    @param work_space Receives the final peaks.
    @param leaf_projection Applied once per element.
    @return An independent root or the first error. */
template <std::ranges::input_range Range, ordered_policy Policy, class Workspace,
          class Projection = std::identity>
    requires leaf_hasher<Policy, position,
                         std::invoke_result_t<Projection&, std::ranges::range_reference_t<Range>>>
[[nodiscard]] boost::system::result<commitment_t<Policy>> compute_root(
    Range&& leaf_range, Policy& tree_policy, Workspace& work_space,
    Projection leaf_projection = {}) {
    auto const build_result = compute_roots(std::forward<Range>(leaf_range), tree_policy,
                                            work_space, std::move(leaf_projection));
    if (!build_result) {
        return build_result.error();
    }
    return work_space.root(tree_policy);
}

/** Reduces an iterator and a possibly different sentinel.
    @tparam Iterator Input iterator.
    @tparam Sentinel End marker.
    @tparam Policy Operations including missing children.
    @tparam Workspace Resettable frontier.
    @tparam Projection Mapping to leaf input.
    @param input_first First element.
    @param input_last Past the final element.
    @param tree_policy Commitment operations.
    @param work_space Receives the final peaks.
    @param leaf_projection Applied once per element.
    @return The root or the first error. */
template <std::input_iterator Iterator, std::sentinel_for<Iterator> Sentinel, ordered_policy Policy,
          class Workspace, class Projection = std::identity>
    requires leaf_hasher<Policy, position,
                         std::invoke_result_t<Projection&, std::iter_reference_t<Iterator>>>
[[nodiscard]] boost::system::result<commitment_t<Policy>> compute_root(
    Iterator input_first, Sentinel const& input_last, Policy& tree_policy, Workspace& work_space,
    Projection leaf_projection = {}) {
    work_space.clear();
    auto const build_result =
        detail::append_sequence(work_space, input_first, input_last, tree_policy, leaf_projection);
    if (!build_result) {
        return build_result.error();
    }
    return work_space.root(tree_policy);
}
}  // namespace webcpp::hash::trees
#endif
