//! Block ranges and `X-Forwarded-For` headers.
#![no_main]

use darkfi_lightwalletd::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::range_and_forwarded(data));
