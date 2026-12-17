//! Feeds arbitrary text to the shell tokenizer and parser (fsh::parse::parse runs both).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = core::str::from_utf8(data) {
        let _ = fsh::parse::parse(src);
        // the mode the shell that ships uses
        let _ = fsh::parse::parse_strict(src);
    }
});
