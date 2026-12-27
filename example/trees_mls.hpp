// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 9420 section 7.8, TreeHashInput for an already checked public node.
// A missing body means blank. The calling MLS layer validates every occupied body.
#ifndef WEBCPP_HASH_EXAMPLE_TREES_MLS_HPP
#define WEBCPP_HASH_EXAMPLE_TREES_MLS_HPP

#include <webcpp/hash/trees/policies.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace example::mls {

using view = std::span<std::uint8_t const>;

template <std::size_t Size>
using digest_result = boost::system::result<std::array<std::uint8_t, Size>>;

// tag::tree-input[]
template <class Digest, std::size_t Size>
digest_result<Size> leaf_hash(std::uint32_t index, view body) {
    std::array<std::uint8_t, 6> const header{
        1,
        static_cast<std::uint8_t>(index >> 24U),
        static_cast<std::uint8_t>(index >> 16U),
        static_cast<std::uint8_t>(index >> 8U),
        static_cast<std::uint8_t>(index),
        static_cast<std::uint8_t>(!body.empty()),
    };
    return webcpp::hash::trees::hash_pieces<Digest, Size>({header, body});
}

// This hashes a parent TreeHashInput. ParentHashInput in section 7.9 uses a different preimage.
template <class Digest, std::size_t Size>
digest_result<Size> parent_hash(view body, view left, view right) {
    static_assert(Size == 32 || Size == 48 || Size == 64);
    std::array<std::uint8_t, 2> const header{2, static_cast<std::uint8_t>(!body.empty())};
    // Length 64 already needs two bytes in MLS.
    constexpr std::array<std::uint8_t, 2> encoded{Size, Size};
    view const length{encoded.data(), Size == 64 ? 2U : 1U};
    return webcpp::hash::trees::hash_pieces<Digest, Size>(
        {header, body, length, left, length, right});
}

// end::tree-input[]

}  // namespace example::mls
#endif  // WEBCPP_HASH_EXAMPLE_TREES_MLS_HPP
