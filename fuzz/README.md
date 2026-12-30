# Fuzz targets

libFuzzer targets for the code that reads untrusted input. They work on stable Rust, without `cargo fuzz`:

```sh
scripts/fuzz.sh                      # list targets
scripts/fuzz.sh session_upload 600   # one target for 10 minutes
FUZZ_JOBS=2 scripts/fuzz.sh all 300  # every target for 5 minutes, two at a time
```

| Target | Input | Who controls it |
|---|---|---|
| `bounded_codec_decode` | Every request type as it arrives on the wire | any client |
| `session_upload` | Chunks of a UnifOMR session upload | any client |
| `window_requests` | Published range counts, and the block ranges that a wallet asks for | miners and senders (counts), any client (ranges) |
| `clue_directory` | Clue-key registrations, and stored rows of the directory and the counts | any client, or a damaged disk |
| `http_range_and_xff` | Block ranges with padding, and `X-Forwarded-For` headers | any client |

The targets check properties, not only that nothing panics. For example, a decoded request passes the same limits again, a window that the server accepts keeps the size limits, and a padded range keeps its size rules. The entry points are in [`src/fuzzing.rs`](../src/fuzzing.rs), which exists only with `--cfg fuzzing`.

The parsers of clues, detection keys and Round-2 queries belong to `blackhawk-unifomr` and are fuzzed in [`blackhawk`](https://github.com/nighthawk-apps/blackhawk).

Inputs are capped at 8 KiB. `FUZZ_MAX_LEN` overrides that. Valid inputs in `seeds/` are committed. New inputs go to `corpus/`, which is not.

A crash is written to `fuzz/artifacts/<target>/`. Replay it with `fuzz/target/<triple>/release/<target> <file>`, and add it to `seeds/<target>/` with the fix.

CI runs every target for 15 seconds on a pull request and for 10 minutes each night. The crate has its own workspace and lockfile, with the same patches as the server, so the code under test is the code that ships.
