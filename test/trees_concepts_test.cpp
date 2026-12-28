// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/trees/concepts.hpp>
#include <webcpp/hash/trees/consistency.hpp>
#include <webcpp/hash/trees/frontier.hpp>
#include <webcpp/hash/trees/proof.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <concepts>

namespace {

namespace t = webcpp::hash::trees;
using boost::system::result;

struct parent_only {
    using commitment_type = int;
    result<int> parent(t::position, int, int);
};

template <class ParentResult>
struct log_profile {
    using commitment_type = int;
    ParentResult parent(t::position, int, int);
    static constexpr bool append_only = true;
    result<int> leaf(t::position, int);
    result<int> unpaired(t::position, int);
    result<int> empty_root();
};

using log_policy = log_profile<result<int>>;
using wrong = log_profile<int>;

struct mutable_policy : log_policy {
    static constexpr bool append_only = false;
};

// GEN-004, GEN-045. Check overload resolution with the same range and workspace.
template <class Policy>
concept reduces = requires(Policy p, std::array<int, 2> leaves, t::basic_frontier<int, 2> work) {
    t::compute_root(leaves, p, work);
    t::compute_root(leaves.begin(), leaves.end(), p, work);
};

template <class Policy>
concept proves_prefix = requires(Policy p, std::array<int, 2> leaves, t::basic_proof<int, 2> path) {
    t::make_consistency_proof(leaves, 1, path, p);
};

template <class Policy>
concept checks_prefix = requires(Policy p, t::basic_proof<int, 2> path) {
    t::verify_consistency(2, 3, 1, 2, path.view(), p);
};

static_assert(reduces<log_policy> && reduces<mutable_policy>);
static_assert(!reduces<wrong> && !reduces<parent_only>);
static_assert(proves_prefix<log_policy> && !proves_prefix<mutable_policy>);
static_assert(checks_prefix<log_policy> && !checks_prefix<mutable_policy>);

static_assert(t::binary_parent_hasher<parent_only> && !t::binary_parent_hasher<wrong>);
static_assert(!t::binary_parent_hasher<int>);
static_assert(t::ordered_policy<log_policy> && !t::ordered_policy<parent_only>);
static_assert(t::append_only_policy<log_policy> && !t::append_only_policy<parent_only>);
static_assert(t::leaf_hasher<log_policy, t::position, int> &&
              !t::leaf_hasher<parent_only, t::position, int>);
static_assert(std::same_as<t::commitment_t<log_policy>, int>);

}  // namespace

int main() {
    return boost::report_errors();
}
