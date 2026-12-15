// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/timing_coverage.hpp"

#include <webcpp/hash/backends/bitcoin_crypto.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>

int main() {
    namespace test = webcpp::test;
    using webcpp::hash::backends::bitcoin_crypto;
    test::check_and_run("bitcoin_crypto", test::keyed_calls<bitcoin_crypto>());
    test::uncover_digests<bitcoin_crypto>();
    return webcpp::test::exit_status(boost::report_errors());
}
