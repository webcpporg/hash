// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <boost/core/lightweight_test.hpp>
#include <webcpp/hash/trees/concepts.hpp>

namespace t = webcpp::hash::trees;
using boost::system::result;

struct parent_only {
    using commitment_type = int;
    result<int> parent(t::position, int, int);
};

struct log_policy : parent_only {
    static constexpr bool append_only = true;
    result<int> leaf(t::position, int);
    result<int> unpaired(t::position, int);
    result<int> empty_root();
};

struct wrong : log_policy {
    int parent(t::position, int, int);
};

static_assert(t::binary_parent_hasher<parent_only> && !t::binary_parent_hasher<wrong>);
static_assert(!t::binary_parent_hasher<int>);
static_assert(t::ordered_policy<log_policy> && !t::ordered_policy<parent_only>);
static_assert(t::append_only_policy<log_policy> && !t::append_only_policy<parent_only>);
static_assert(t::leaf_hasher<log_policy, t::position, int> &&
              !t::leaf_hasher<parent_only, t::position, int>);
static_assert(std::same_as<t::commitment_t<log_policy>, int>);

int main() {
    return boost::report_errors();
}
