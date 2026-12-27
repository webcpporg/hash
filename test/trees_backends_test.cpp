// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include <boost/core/lightweight_test.hpp>
#include <webcpp/hash/backends/bearssl.hpp>
#include <webcpp/hash/backends/hash2.hpp>
#include <webcpp/hash/trees/policies.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace wh = webcpp::hash;
    using tag = wh::digests::sha2_256;
    std::array<std::uint8_t, 32> left{}, right{};
    for (unsigned i = 0; i < 256; ++i) {
        left[0] = static_cast<std::uint8_t>(i);
        right[31] = static_cast<std::uint8_t>(255 - i);
        auto first = wh::trees::hash_pieces<tag, 32, wh::backends::hash2>({left, right});
        auto other = wh::trees::hash_pieces<tag, 32, wh::backends::bearssl>({left, right});
        BOOST_TEST(first && other && *first == *other);
    }
    return boost::report_errors();
}
