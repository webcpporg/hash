// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_HASH_ACCUMULATORS_MUHASH3072_HPP
#define WEBCPP_HASH_ACCUMULATORS_MUHASH3072_HPP

#include <webcpp/hash/config.hpp>
#include <webcpp/hash/error.hpp>

#ifndef WEBCPP_HASH_HAS_BITCOIN_CRYPTO
#error "Add /webcpp/hash//bitcoin_crypto to the program's Jamfile"
#endif

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::hash::accumulators {

/**
 MuHash over a multiset of byte strings.

 Repeated elements contribute repeatedly.
 Removing an absent element records a negative contribution. Membership is unknown.
*/
class muhash3072 {
    // Two 3072-bit factors. The implementation checks size, alignment and lifetime.
    alignas(8) std::array<std::byte, std::size_t{2} * (3072U / 8U)> state_{};

    muhash3072() noexcept;

public:
    /** A 32-byte snapshot. */
    using digest_type = std::array<std::uint8_t, 32>;

    /** Creates an empty accumulator.
     *
     * @return The identity or a backend initialization error.
     */
    [[nodiscard]] static boost::system::result<muhash3072> make() noexcept;

    /** Copies both factors.
     *
     * @param other The partition to copy.
     */
    muhash3072(muhash3072 const& other) noexcept;
    /** Replaces both factors.
     *
     * @param other The partition to copy.
     * @return This accumulator.
     */
    muhash3072& operator=(muhash3072 const& other) noexcept;

    /** Adds one occurrence.
     *
     * @param item One element, possibly empty.
     * @return This accumulator.
     */
    muhash3072& insert(std::span<std::uint8_t const> item) noexcept;
    /** Subtracts one occurrence, even if absent.
     *
     * @param item One element, possibly empty.
     * @return This accumulator.
     */
    muhash3072& remove(std::span<std::uint8_t const> item) noexcept;

    /** Adds a partition.
     *
     * @param other The partition to add.
     * @return This accumulator.
     */
    muhash3072& operator+=(muhash3072 const& other) noexcept;
    /** Subtracts a partition.
     *
     * @param other The partition to subtract.
     * @return This accumulator.
     */
    muhash3072& operator-=(muhash3072 const& other) noexcept;

    /** Combines two partitions.
     *
     * @param a The first partition.
     * @param b The second partition.
     * @return Their sum.
     */
    friend muhash3072 operator+(muhash3072 a, muhash3072 const& b) noexcept {
        a += b;
        return a;
    }

    /** Computes a partition difference.
     *
     * @param a The initial partition.
     * @param b The partition to subtract.
     * @return Their difference.
     */
    friend muhash3072 operator-(muhash3072 a, muhash3072 const& b) noexcept {
        a -= b;
        return a;
    }

    /** Finalizes a copy of the current state.
     *
     * @return The raw digest in wire order.
     */
    [[nodiscard]] digest_type digest() const noexcept;
};

}  // namespace webcpp::hash::accumulators

#endif
