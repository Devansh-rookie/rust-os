//! Replays the checked-in fuzz seed corpus (fuzz/corpus/fsh) through the same entry point the
//! cargo-fuzz target uses, so the corpus runs on every stable `cargo hosttest`. Files named
//! `ok-*` must be accepted and `err-*` must be rejected; any panic fails the test.
use std::{fs, path::PathBuf};

fn corpus() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/fsh");
    let mut v: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("corpus dir {}: {e}", dir.display()))
        .map(|e| {
            let p = e.expect("dir entry").path();
            (
                p.file_name().expect("name").to_string_lossy().into_owned(),
                fs::read(&p).expect("read"),
            )
        })
        .collect();
    v.sort();
    assert!(
        v.iter().any(|(n, _)| n.starts_with("ok-")),
        "corpus needs an accepted seed"
    );
    assert!(
        v.iter().any(|(n, _)| n.starts_with("err-")),
        "corpus needs a rejected seed"
    );
    v
}

#[test]
fn replays_fuzz_corpus() {
    for (name, data) in corpus() {
        let src = std::str::from_utf8(&data).unwrap_or_else(|e| panic!("{name}: {e}"));
        let r = fsh::parse::parse(src);
        // the mode the shell uses: stricter, so only "does not panic" holds for every seed
        let _ = fsh::parse::parse_strict(src);
        match name.split('-').next() {
            Some("ok") => assert!(r.is_ok(), "{name}: {:?}", r.err()),
            Some("err") => assert!(r.is_err(), "{name} was accepted"),
            _ => panic!("{name}: corpus files must start with ok- or err-"),
        }
    }
}
