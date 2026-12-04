// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A bare <windows.h> (no NOMINMAX, no WIN32_LEAN_AND_MEAN) before every public header of hash,
// every backend's included, and max and min used as functions after them. A bare <windows.h>
// defines the macros min and max for the whole program, which is what its author asked for: every
// header writes `(std::numeric_limits<T>::max)()` and `(std::min)(a, b)`, which no macro expands.
// Before that, a header that wrote `std::numeric_limits<T>::max()` (detail/limits.hpp) stopped
// MSVC with C2589 where crypto's HPKE included webcpp::hash's HKDF after <windows.h>. Elsewhere
// than Windows the program is the headers and the calls alone.

#ifdef _WIN32
#include <windows.h>
#endif

#include <webcpp/hash.hpp>
#include <webcpp/hash/backends/bearssl.hpp>
#include <webcpp/hash/backends/openssl.hpp>
#include <webcpp/hash/backends/sodium.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/kdf.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstdint>
#include <span>

int main() {
    // HKDF over pieces and over spans, on its default backend, which reach detail/limits.hpp.
    std::array<std::uint8_t, 32> output{};
    std::array<std::uint8_t, 4> const salt{1, 2, 3, 4};
    std::array<std::uint8_t, 8> const input{5, 6, 7, 8, 9, 10, 11, 12};
    BOOST_TEST(webcpp::hash::hkdf<webcpp::hash::hmac_sha2_256>(output, salt,
                                                               std::span<std::uint8_t const>(input),
                                                               std::span<std::uint8_t const>(salt))
                   .has_value());
    std::array<std::uint8_t, 32> pieces_output{};
    std::span<std::uint8_t const> const whole_input(input);
    std::span<std::uint8_t const> const info(salt);
    BOOST_TEST(webcpp::hash::hkdf<webcpp::hash::hmac_sha2_256>(
                   pieces_output, salt, {whole_input.first(3), whole_input.subspan(3)},
                   webcpp::hash::byte_pieces{info})
                   .has_value());
    BOOST_TEST(output == pieces_output);
    // The program's own max and min, the macros' or the standard's, still work in parentheses.
    BOOST_TEST_EQ((std::max)(1, 2), 2);
    return webcpp::test::exit_status(boost::report_errors());
}
