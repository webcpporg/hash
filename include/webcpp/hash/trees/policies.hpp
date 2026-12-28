// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/** Incremental digests over ordered byte pieces. */
#ifndef WEBCPP_HASH_TREES_POLICIES_HPP
#define WEBCPP_HASH_TREES_POLICIES_HPP

#include <webcpp/hash/config.hpp>

#include <webcpp/hash/byte_pieces.hpp>
#include <webcpp/hash/detail/limits.hpp>
#include <webcpp/hash/digest.hpp>
#include <webcpp/hash/kdf.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace webcpp::hash::trees {
/** Hashes the pieces in their original order without joining them.

    Each piece causes one update. An empty piece adds no bytes to a stream
    digest and counts as one element for a tuple digest.

    @tparam Digest Digest tag.
    @tparam Size Output bytes accepted by the digest.
    @tparam Backend Incremental engine selected for this tag.
    @param input_pieces Borrowed segments, read once.
    @return The final byte array or the first engine error. */
template <class Digest, std::size_t Size, class Backend = default_backend<Digest>>
[[nodiscard]] boost::system::result<std::array<std::uint8_t, Size>> hash_pieces(
    byte_pieces input_pieces) {
    auto hash_state = hasher<Digest, Backend>::make();
    if (!hash_state) {
        return hash_state.error();
    }
    for (auto const byte_span : input_pieces) {
        // A backend can copy into a partial block even for a zero-length update.
        auto const* const piece_data = webcpp::hash::detail::nonnull(byte_span);
        if (auto const step_result = hash_state->update({piece_data, byte_span.size()});
            !step_result) {
            return step_result.error();
        }
    }
    std::array<std::uint8_t, Size> output_bytes{};
    if (auto const final_result = hash_state->finish(output_bytes); !final_result) {
        return final_result.error();
    }
    return output_bytes;
}
}  // namespace webcpp::hash::trees

#endif  // WEBCPP_HASH_TREES_POLICIES_HPP
