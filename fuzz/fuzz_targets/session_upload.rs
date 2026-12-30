//! Chunks of a session-key upload.
#![no_main]

use darkfi_lightwalletd::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzzing::session_upload(data));
