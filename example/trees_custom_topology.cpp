// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// tag::example[]
#include "hex.hpp"
#include "trees_profiles.hpp"

#include <webcpp/hash/trees/fold.hpp>
#include <webcpp/hash/trees/policies.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>

namespace {
enum class handle { root, chapter, appendix, index };
}  // namespace

int main() {
    namespace trees = webcpp::hash::trees;
    using boost::system::result;
    using digest = example::hash_bytes;
    auto const child = [](handle item, std::size_t ordinal) -> result<std::optional<handle>> {
        constexpr std::array entries{handle::chapter, handle::appendix, handle::index};
        if (item == handle::root && ordinal < entries.size()) {
            return std::optional{entries[ordinal]};
        }
        return std::optional<handle>{};
    };
    auto const combine = [](handle item, auto parts) -> result<digest> {
        // The node tag distinguishes all four positions.
        std::array const tag{static_cast<std::uint8_t>(item)};
        if (parts.empty()) {
            return trees::hash_pieces<example::tag_type, 32>({tag});
        }
        return trees::hash_pieces<example::tag_type, 32>({tag, parts[0], parts[1], parts[2]});
    };
    std::array<digest, 4> cache{};
    auto const save = [&](handle item, digest const& hash) -> result<void> {
        cache[static_cast<std::size_t>(item)] = hash;
        return {};
    };
    std::array<trees::fold_frame<handle, digest, 3>, 2> stack{};
    auto const root = trees::fold_hashes(handle::root, child, combine, save, stack);
    if (!root || *root != cache.front()) {
        return 1;
    }
    std::cout << example::hex(*root) << '\n';
}

// end::example[]
