//! Clue-key registrations, and rows of the stored directory and counts.
#![no_main]

use std::sync::LazyLock;

use darkfi_lightwalletd::{cache::Cache, fuzzing};
use libfuzzer_sys::fuzz_target;

static CACHE: LazyLock<(tempfile::TempDir, Cache)> = LazyLock::new(|| {
    let dir = tempfile::tempdir().expect("temporary directory");
    let cache = Cache::new(dir.path().to_str().expect("UTF-8 path")).expect("open cache");
    (dir, cache)
});

fuzz_target!(|data: &[u8]| fuzzing::clue_directory(&CACHE.1, data));
