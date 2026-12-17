//! Program arguments as the spawn system call passes them: one blob of NUL-terminated strings.
//!
//! `"ls\0-l\0/etc\0"` is three arguments; an empty blob is no arguments; an empty argument is a lone
//! NUL. The blob is copied by the kernel to the top of the new process's stack and its address and
//! length arrive in the first two argument registers of the entry point. Everything is checked
//! strictly, by the encoder, by the kernel (which refuses a blob it would not produce itself) and
//! by the decoder in the new process: nothing is truncated or repaired.
#![no_std]
#![forbid(unsafe_code)]

/// Most arguments one process can be started with.
pub const MAX_ARGS: usize = 32;
/// Most bytes of the blob, counting every terminating NUL. Room for a utility's working directory,
/// two operands and a redirect, each a path of the longest kind the file service takes.
pub const MAX_BYTES: usize = 24 * 1024;

/// Largest program file the kernel starts from a caller's memory (and so the largest the shell
/// `run`s from the filesystem).
pub const MAX_IMAGE: usize = 1024 * 1024;
/// Longest path a program can be started under.
pub const MAX_PATH: usize = 128;

/// The name of a process started from a file: its first argument, which must be an absolute path.
///
/// The kernel gives some names a meaning (system programs, utilities, the file service's hold on
/// the disk). Those are names of embedded programs and never contain a `/`, so requiring the
/// leading `/` here is what keeps a program from a file from claiming any of them. Control
/// characters are refused because the name is printed in kernel messages.
pub fn image_name<'a>(args: &Args<'a>) -> Option<&'a str> {
    let name = args.get(0)?;
    let ok = name.starts_with('/') && name.len() <= MAX_PATH && !name.chars().any(char::is_control);
    ok.then_some(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgsError {
    /// More than [MAX_ARGS] arguments.
    TooMany,
    /// The blob (including terminators) would exceed [MAX_BYTES].
    TooLong,
    /// An argument to encode contains a NUL, or a decoded argument is not valid UTF-8.
    BadString,
    /// A non-empty blob that does not end in NUL (an argument cut short).
    Unterminated,
    /// The output buffer is too small.
    NoSpace,
}

/// Writes the arguments into out; returns the blob length.
pub fn encode(args: &[&str], out: &mut [u8]) -> Result<usize, ArgsError> {
    if args.len() > MAX_ARGS {
        return Err(ArgsError::TooMany);
    }
    let mut n = 0usize;
    for a in args {
        if a.as_bytes().contains(&0) {
            return Err(ArgsError::BadString);
        }
        let end = n
            .checked_add(a.len())
            .and_then(|e| e.checked_add(1))
            .filter(|e| *e <= MAX_BYTES)
            .ok_or(ArgsError::TooLong)?;
        let dst = out.get_mut(n..end).ok_or(ArgsError::NoSpace)?;
        dst[..a.len()].copy_from_slice(a.as_bytes());
        dst[a.len()] = 0;
        n = end;
    }
    Ok(n)
}

/// A validated blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args<'a> {
    blob: &'a [u8],
    count: usize,
}

/// Checks a blob completely (length, termination, count, UTF-8) and returns a view of it.
pub fn parse(blob: &[u8]) -> Result<Args<'_>, ArgsError> {
    if blob.len() > MAX_BYTES {
        return Err(ArgsError::TooLong);
    }
    if blob.last().is_some_and(|b| *b != 0) {
        return Err(ArgsError::Unterminated);
    }
    let mut count = 0;
    let mut rest = blob;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(ArgsError::Unterminated)?;
        core::str::from_utf8(&rest[..end]).map_err(|_| ArgsError::BadString)?;
        count += 1;
        if count > MAX_ARGS {
            return Err(ArgsError::TooMany);
        }
        rest = &rest[end + 1..];
    }
    Ok(Args { blob, count })
}

impl<'a> Args<'a> {
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// The i-th argument.
    pub fn get(&self, i: usize) -> Option<&'a str> {
        self.iter().nth(i)
    }
    pub fn iter(&self) -> ArgsIter<'a> {
        ArgsIter { rest: self.blob }
    }
}

pub struct ArgsIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for ArgsIter<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if self.rest.is_empty() {
            return None;
        }
        // the blob was validated: every argument ends in NUL and is UTF-8
        let end = self.rest.iter().position(|b| *b == 0)?;
        let s = core::str::from_utf8(&self.rest[..end]).ok()?;
        self.rest = &self.rest[end + 1..];
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{string::String, vec, vec::Vec};

    fn enc(a: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; MAX_BYTES];
        let n = encode(a, &mut b).unwrap();
        b.truncate(n);
        b
    }

    #[test]
    fn round_trip() {
        let b = enc(&["ls", "-l", "/etc"]);
        assert_eq!(b, b"ls\0-l\0/etc\0");
        let a = parse(&b).unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(a.iter().collect::<Vec<_>>(), ["ls", "-l", "/etc"]);
        assert_eq!(a.get(1), Some("-l"));
        assert_eq!(a.get(3), None);
    }

    #[test]
    fn no_arguments_is_an_empty_blob() {
        assert!(enc(&[]).is_empty());
        let a = parse(&[]).unwrap();
        assert!(a.is_empty());
        assert_eq!(a.iter().next(), None);
    }

    #[test]
    fn an_empty_argument_is_one_nul() {
        assert_eq!(enc(&[""]), [0]);
        assert_eq!(enc(&["", ""]), [0, 0]);
        let b = enc(&["a", "", "b"]);
        let a = parse(&b).unwrap();
        assert_eq!(a.iter().collect::<Vec<_>>(), ["a", "", "b"]);
    }

    #[test]
    fn limits_are_exact() {
        let sixteen = ["x"; MAX_ARGS];
        assert_eq!(parse(&enc(&sixteen)).unwrap().len(), MAX_ARGS);
        let mut b = vec![0u8; 2 * MAX_BYTES];
        assert_eq!(
            encode(&["x"; MAX_ARGS + 1], &mut b),
            Err(ArgsError::TooMany)
        );
        // MAX_BYTES - 1 characters + NUL fits, one more does not
        let fits: String = "a".repeat(MAX_BYTES - 1);
        assert_eq!(enc(&[fits.as_str()]).len(), MAX_BYTES);
        let over: String = "a".repeat(MAX_BYTES);
        assert_eq!(encode(&[over.as_str()], &mut b), Err(ArgsError::TooLong));
        // two arguments that together overflow by one byte
        let half: String = "a".repeat(MAX_BYTES / 2 - 1);
        assert_eq!(enc(&[half.as_str(), half.as_str()]).len(), MAX_BYTES);
        let big: String = "a".repeat(MAX_BYTES / 2);
        assert_eq!(
            encode(&[half.as_str(), big.as_str()], &mut b),
            Err(ArgsError::TooLong)
        );
    }

    #[test]
    fn encoder_rejects_nul_and_small_buffers() {
        let mut b = [0u8; 8];
        assert_eq!(encode(&["a\0b"], &mut b), Err(ArgsError::BadString));
        assert_eq!(encode(&["abcdefgh"], &mut b), Err(ArgsError::NoSpace));
        assert_eq!(encode(&["abcdefg"], &mut b), Ok(8));
        let mut empty = [0u8; 0];
        assert_eq!(encode(&[], &mut empty), Ok(0));
        assert_eq!(encode(&[""], &mut empty), Err(ArgsError::NoSpace));
    }

    #[test]
    fn decoder_is_strict() {
        assert_eq!(parse(b"abc"), Err(ArgsError::Unterminated));
        assert_eq!(parse(b"a\0b"), Err(ArgsError::Unterminated));
        assert_eq!(parse(&[0xff, 0]), Err(ArgsError::BadString));
        assert_eq!(parse(&[0xc3, 0]), Err(ArgsError::BadString)); // truncated two-byte sequence
        assert_eq!(parse(&[b'a'; MAX_BYTES + 1]), Err(ArgsError::TooLong));
        let mut many = Vec::new();
        for _ in 0..=MAX_ARGS {
            many.extend_from_slice(b"x\0");
        }
        assert_eq!(parse(&many), Err(ArgsError::TooMany));
        // sixteen empty arguments is fine, seventeen is not
        assert!(parse(&[0; MAX_ARGS]).is_ok());
        assert_eq!(parse(&[0; MAX_ARGS + 1]), Err(ArgsError::TooMany));
    }

    #[test]
    fn a_program_from_a_file_is_named_by_an_absolute_path() {
        let name = |a: &[&str]| {
            let b = enc(a);
            image_name(&parse(&b).unwrap()).map(String::from)
        };
        assert_eq!(name(&["/bin/x", "-v"]).as_deref(), Some("/bin/x"));
        // no name an embedded program could have
        for n in [
            "vfsd",
            "authd",
            "ls",
            "kill-race",
            "bin/x",
            "./vfsd",
            "",
            " /x",
        ] {
            assert_eq!(name(&[n]), None, "{n:?}");
        }
        assert_eq!(name(&[]), None);
        for n in [
            "/a\nselftest: OK",
            "/a\rb",
            "/a\x1b[2J",
            "/a\x7f",
            "/a\u{9b}",
        ] {
            assert_eq!(name(&[n]), None, "{n:?}");
        }
        let longest = std::format!("/{}", "a".repeat(MAX_PATH - 1));
        assert_eq!(name(&[longest.as_str()]).as_deref(), Some(longest.as_str()));
        let over = std::format!("/{}", "a".repeat(MAX_PATH));
        assert_eq!(name(&[over.as_str()]), None);
    }

    #[test]
    fn utf8_arguments_survive() {
        let b = enc(&["héllo", "日本"]);
        let a = parse(&b).unwrap();
        assert_eq!(a.get(0), Some("héllo"));
        assert_eq!(a.get(1), Some("日本"));
    }

    #[test]
    fn exhaustive_short_blobs_never_panic_and_round_trip_when_valid() {
        // every blob of up to 3 bytes drawn from {0, 'a', 0xff}
        let alphabet = [0u8, b'a', 0xff];
        let mut blobs: Vec<Vec<u8>> = vec![vec![]];
        for _ in 0..3 {
            let prev = blobs.clone();
            for b in prev {
                for c in alphabet {
                    let mut n = b.clone();
                    n.push(c);
                    blobs.push(n);
                }
            }
        }
        for b in blobs {
            if let Ok(a) = parse(&b) {
                let v: Vec<&str> = a.iter().collect();
                assert_eq!(v.len(), a.len());
                assert_eq!(enc(&v), b);
            }
        }
    }
}
