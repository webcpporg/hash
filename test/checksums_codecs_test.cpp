// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// checksums::double_sha256 is a checksum codecs' base58 takes (design D1): the translation unit
// that includes codecs, beside checksums_test.cpp, which includes none.

#include <webcpp/hash/checksums.hpp>

#include <webcpp/codecs/base58.hpp>

#include <cstddef>

static_assert(webcpp::codecs::formats::base58_checksum<webcpp::hash::checksums::double_sha256>);
static_assert(webcpp::hash::checksums::double_sha256::size == 4);

int main() {
    return 0;
}
