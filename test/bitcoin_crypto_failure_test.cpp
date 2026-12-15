// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A failing bridge exercises the public error path without allocating huge inputs.
#include "support/wipe_record.hpp"

#include <webcpp/hash/backends/bitcoin_crypto.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>

namespace webcpp::hash::detail::btc {
extern "C" void WEBCPP_HASH_DETAIL_BITCOIN_CANARY() noexcept {}

namespace {
bool reject(void* storage, std::uint8_t const* /*key*/, std::size_t /*size*/) noexcept {
    *static_cast<std::byte*>(storage) = std::byte{0xaa};
    return false;
}
}  // namespace

extern "C" {
constinit operations const webcpp_hash_btc_v1_hmac256{
    .start = reject,
    .append = nullptr,
    .finish = nullptr,
};
constinit operations const webcpp_hash_btc_v1_sha256{
    .start = reject,
    .append = nullptr,
    .finish = nullptr,
};
}
}  // namespace webcpp::hash::detail::btc

int main() {
    namespace hash = webcpp::hash;
    using provider = hash::backends::bitcoin_crypto;
    using tag = hash::macs::hmac<hash::digests::sha2_256>;
    std::array<std::uint8_t, 32> out{};
    std::array<std::uint8_t, 32> const zero{};
    out.fill(0xa5);
    webcpp::test::clear_wipes();
    auto const failed = hash::mac<tag, provider>(out, {}, {});
    BOOST_TEST(!failed && failed.error() == hash::error::backend_failure);
    BOOST_TEST(out == zero);
    auto const sizes = webcpp::test::wiped_sizes();
    BOOST_TEST(std::ranges::count(sizes, 208) >= 1);
    auto const stream = hash::hasher<hash::digests::sha2_256, provider>::make();
    BOOST_TEST(!stream && stream.error() == hash::error::backend_failure);
    hash::detail::btc::hmac256 state;
    state.consumed = hash::detail::btc::byte_limit;
    auto const overflow = state.append(out);
    BOOST_TEST(!overflow && overflow.error() == hash::error::input_too_long);
    return boost::report_errors();
}
