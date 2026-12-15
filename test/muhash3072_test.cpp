// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <webcpp/hash/accumulators/muhash3072.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <span>
#include <string_view>

namespace {

using webcpp::hash::accumulators::muhash3072;
using node = std::array<std::uint8_t, 32>;

bool matches(node const& digest, std::string_view hex) {
    constexpr std::string_view alphabet = "0123456789abcdef";
    if (hex.size() != 2 * digest.size()) {
        return false;
    }
    for (auto const byte : digest) {
        if (hex[0] != alphabet[byte >> 4U] || hex[1] != alphabet[byte & 15U]) {
            return false;
        }
        hex.remove_prefix(2);
    }
    return true;
}

void accumulator_tests() {
    auto fresh = muhash3072::make();
    BOOST_TEST(fresh.has_value());
    if (!fresh) {
        return;
    }
    auto state = *fresh;
    // Wire order. The Core Python test displays the last digest reversed.
    BOOST_TEST(matches(state.digest(),
                       "c85525462fdcf30a2c18d6f4b92923000974355c2477f59594d2c205a1d25add"));
    state.insert({});
    BOOST_TEST(matches(state.digest(),
                       "e19a5a8286309f787a21e57854c87be1a8141868489939a8697c033c75318c62"));
    state.remove({});
    BOOST_TEST(state.digest() == fresh->digest());

    node const a{};
    node const b{1};
    node const c{2};
    state.insert(a);
    state.insert(b);
    state.remove(c);
    BOOST_TEST(matches(state.digest(),
                       "63587d602a00105f62d2683610fffc82340de446664a02da2ad3cb00b112d310"));
    auto const snapshot = state.digest();
    auto left = *fresh;
    auto right = *fresh;
    left.remove(c);
    left.insert(b);
    right.insert(a);
    auto const partitions = std::array{right, left};
    BOOST_TEST(std::reduce(partitions.begin(), partitions.end(), *fresh).digest() == snapshot);
    BOOST_TEST((state - right).digest() == left.digest());
    BOOST_TEST((left + right).digest() == snapshot);
    state.insert(a);
    BOOST_TEST(state.digest() != snapshot);
    state.remove(a);
    BOOST_TEST(state.digest() == snapshot);
    state += state;
    BOOST_TEST(state.digest() == (left + right + left + right).digest());
    state -= state;
    BOOST_TEST(state.digest() == fresh->digest());
    state = left;
    BOOST_TEST(state.digest() == left.digest());
}

}  // namespace

#ifdef WITH_BITCOIN
void test_accumulator() {
    accumulator_tests();
}
#else
int main() {
    accumulator_tests();
    return boost::report_errors();
}
#endif
