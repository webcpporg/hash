// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_TEST_HASH_SUPPORT_UTREEXO_HPP
#define WEBCPP_TEST_HASH_SUPPORT_UTREEXO_HPP

#include <webcpp/hash/trees/forest.hpp>

#include <webcpp/hash/trees/policies.hpp>

#include <array>
#include <boost/system/result.hpp>
#include <cstdint>

namespace webcpp::test::utreexo {
namespace trees = webcpp::hash::trees;

using digest = std::array<std::uint8_t, 32>;
using node = trees::forest_node<digest>;
using snapshot = trees::forest_snapshot<digest>;
using point = trees::forest_position;
using boost::system::result;

struct profile {
    using commitment_type = digest;
    bool fail{};

    template <class Position>
    [[nodiscard]] result<digest> parent(Position /*location*/, digest const& left,
                                        digest const& right) const {
        if (fail) {
            return hash::error::backend_failure;
        }
        return trees::hash_pieces<hash::digests::sha2_512_256, 32>({left, right});
    }

    [[nodiscard]] static result<digest> leaf(trees::position /*location*/, digest const& value) {
        return value;
    }
};

inline result<digest> fixture_leaf(std::uint8_t byte) {
    return trees::hash_pieces<hash::digests::sha2_256, 32>({std::array<std::uint8_t, 1>{byte}});
}

}  // namespace webcpp::test::utreexo

#endif
