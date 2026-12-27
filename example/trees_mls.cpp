// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "trees_mls.hpp"
#include "hex.hpp"

#include <webcpp/hash/kdf.hpp>
#include <webcpp/hash/trees/fold.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>

int main() {
    namespace trees = webcpp::hash::trees;
    using boost::system::result;
    using digest = std::array<std::uint8_t, 32>;
    using suite_hash = webcpp::hash::digests::sha2_256;  // Suite 1

    // Public commitments at positions 0 and 2 of the first MLS WG validation tree.
    // The MLS layer owns decoding, credentials and signature verification.
    auto const first =
        example::from_hex("6f9e6f4986032c65ab08dbdc329fa2e8ee4e069a5ffd148f8c8baa30108a4e13");
    auto const second =
        example::from_hex("135d5ae4cd847ad243ad9714213de9839785b3a48d0cb34e8aed817d49bff678");
    // The public key with a one-byte length, then empty parent hash and unmerged set.
    auto const parent =
        example::from_hex("20566e1f1bddcf6b9a3415e3022c316cb09ba33733f6a307a42c7db653ff6ead7b0000");
    std::array<digest, 3> hashes{};
    std::ranges::copy(first, hashes[0].begin());
    std::ranges::copy(second, hashes[2].begin());
    auto const child = [](std::size_t index,
                          std::size_t ordinal) -> result<std::optional<std::size_t>> {
        if (index == 1 && ordinal < 2) {
            return std::optional{2 * ordinal};
        }
        return std::optional<std::size_t>{};
    };
    auto const save = [&](std::size_t index, digest const& hash) -> result<void> {
        hashes[index] = hash;
        return {};
    };
    std::array<trees::fold_frame<std::size_t, digest>, 2> stack{};
    // Removing leaf 0 blanks it and its path. Leaf 1 keeps its cached commitment.
    for (bool const removed : {false, true}) {
        auto const compute = [&](std::size_t index, auto parts) -> result<digest> {
            if (index == 1) {
                example::mls::view const payload = removed ? example::mls::view{} : parent;
                return example::mls::parent_hash<suite_hash, 32>(payload, parts[0], parts[1]);
            }
            if (removed && index == 0) {
                return example::mls::leaf_hash<suite_hash, 32>(0, {});
            }
            return hashes[index];
        };
        auto const root = trees::fold_hashes(std::size_t{1}, child, compute, save, stack);
        if (!root) {
            return 1;
        }
        std::cout << (removed ? "After removal\n" : "Original\n");
        for (std::size_t i = 0; i < hashes.size(); ++i) {
            std::cout << i << ' ' << example::hex(hashes[i]) << '\n';
        }
    }
}

// end::example[]
