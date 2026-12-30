//! Requests as they arrive on the wire. First byte: request type.
#![no_main]

use darkfi_lightwalletd::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::request(data));
