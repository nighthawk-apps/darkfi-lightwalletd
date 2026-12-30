//! Published counts and the windows that wallets ask for.
#![no_main]

use darkfi_lightwalletd::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::window(data));
