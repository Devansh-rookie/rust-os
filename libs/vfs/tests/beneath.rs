//! Confined ("beneath") resolution: the traversal rows of docs/SANDBOXING.md 9.1 that concern
//! paths, every operation under confinement, and a model-based randomized test that no operation
//! can read, change or even resolve to a node outside the root's subtree.
#[path = "common/disk.rs"]
mod disk;
use perm::Cred;
use std::collections::BTreeSet;
use vfs::{Errno, Ino, Kind, Vfs};

const APP: u32 = 10_001;

fn app() -> Cred {
    Cred::new(APP, APP, &[]).unwrap()
}

/// /etc/shadow (0600 root), /etc/canary, /apps/app1 (the root, owned by the app) with a file,
/// a directory and the hostile links of the table. /outside is world-writable so that only
/// confinement (not permission bits) can stop writes there.
struct World {
    v: Vfs,
    root: Ino,
}

fn world() -> World {
    let mut v = disk::vfs();
    v.mkdir_p("/", "/etc", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
    v.chmod("/", "/etc/shadow", 0o600).unwrap();
    v.write_file("/", "/etc/canary", b"canary", false).unwrap();
    v.mkdir_p("/", "/outside", 0o777).unwrap();
    v.write_file("/", "/outside/f", b"o", false).unwrap();
    v.chmod("/", "/outside/f", 0o666).unwrap();
    let root = v.mkdir_p("/", "/apps/app1", 0o700).unwrap();
    v.set_owner(root, APP, APP).unwrap();
    let mk = |v: &mut Vfs, p: &str, dir: bool| {
        let i = if dir {
            v.mkdir("/", p, 0o755).unwrap()
        } else {
            v.create_file("/", p, 0o644).unwrap()
        };
        v.set_owner(i, APP, APP).unwrap();
        i
    };
    mk(&mut v, "/apps/app1/a", true);
    mk(&mut v, "/apps/app1/a/deep", true);
    let f = mk(&mut v, "/apps/app1/a/file", false);
    v.write_at(f, 0, b"mine").unwrap();
    for (target, name) in [
        ("/etc/shadow", "abs_link"),
        ("../..", "up_link"),
        ("../../etc/shadow", "rel_link"),
        ("loop2", "loop1"),
        ("loop1", "loop2"),
        ("a/file", "ok_link"),
        ("/apps/app1/a/file", "abs_inside_link"),
        ("/etc", "abs_dir_link"),
    ] {
        let p = format!("/apps/app1/{name}");
        v.symlink(target, "/", &p).unwrap();
        let i = v.resolve("/", &p, false).unwrap();
        v.set_owner(i, APP, APP).unwrap();
    }
    // a hard link to /etc/shadow made by privileged code inside the root
    v.link("/", "/etc/shadow", "/apps/app1/hl").unwrap();
    World { v, root }
}

fn confined<R>(w: &mut World, f: impl FnOnce(&mut Vfs) -> R) -> R {
    let root = w.root;
    w.v.confined(root, app(), f).unwrap()
}

#[test]
fn traversal_rows_that_concern_paths() {
    let mut w = world();
    let shadow = w.v.resolve("/", "/etc/shadow", true).unwrap();
    let r = |w: &mut World, p: &str| confined(w, |v| v.resolve("/", p, true));
    // ../../etc/shadow: .. above the root is EACCES, never clamped to the root
    assert_eq!(r(&mut w, "../../etc/shadow"), Err(Errno::Access));
    assert_eq!(r(&mut w, ".."), Err(Errno::Access));
    assert_eq!(r(&mut w, "../"), Err(Errno::Access));
    assert_eq!(r(&mut w, "./.."), Err(Errno::Access));
    assert_eq!(r(&mut w, "../apps/app1"), Err(Errno::Access));
    // absolute paths are EINVAL (also /apps/app1/..., which is inside)
    assert_eq!(r(&mut w, "/etc/shadow"), Err(Errno::Inval));
    assert_eq!(r(&mut w, "/apps/app1/a/file"), Err(Errno::Inval));
    assert_eq!(r(&mut w, "/"), Err(Errno::Inval));
    assert_eq!(r(&mut w, "//"), Err(Errno::Inval));
    // a/../../x
    assert_eq!(r(&mut w, "a/../../x"), Err(Errno::Access));
    assert_eq!(r(&mut w, "a/../x"), Err(Errno::NoEnt));
    // names: too long and embedded NUL never resolve (the wire layer rejects both earlier)
    assert_eq!(r(&mut w, &"x".repeat(256)), Err(Errno::NameTooLong));
    assert_eq!(r(&mut w, "a/fi\0le"), Err(Errno::NoEnt));
    let long: String = std::iter::repeat_n("a/..", 31)
        .collect::<Vec<_>>()
        .join("/");
    assert_eq!(long.len(), 154);
    assert!(r(&mut w, &long).is_ok(), "a/../a/.. stays beneath");
    // empty, "." and ".." only
    assert_eq!(r(&mut w, ""), Err(Errno::NoEnt));
    assert_eq!(r(&mut w, "."), Ok(w.root));
    assert_eq!(r(&mut w, "./."), Ok(w.root));
    assert_eq!(r(&mut w, "a/.."), Ok(w.root));
    assert_eq!(r(&mut w, "../.."), Err(Errno::Access));
    // symlinks: absolute to /etc/shadow, relative ../.., loop
    assert_eq!(r(&mut w, "abs_link"), Err(Errno::Access));
    assert_eq!(r(&mut w, "rel_link"), Err(Errno::Access));
    assert_eq!(r(&mut w, "up_link"), Err(Errno::Access));
    assert_eq!(r(&mut w, "up_link/etc/shadow"), Err(Errno::Access));
    assert_eq!(r(&mut w, "abs_dir_link/shadow"), Err(Errno::Access));
    assert_eq!(
        r(&mut w, "abs_inside_link"),
        Err(Errno::Access),
        "absolute is never followed"
    );
    assert_eq!(r(&mut w, "loop1"), Err(Errno::Loop));
    assert_eq!(r(&mut w, "loop1/x"), Err(Errno::Loop));
    // a relative link that stays beneath is followed
    let file = r(&mut w, "a/file").unwrap();
    assert_eq!(r(&mut w, "ok_link"), Ok(file));
    assert_ne!(file, shadow);
    // the link itself is not followed by lstat/readlink/unlink: it can be examined and removed
    let st = confined(&mut w, |v| v.stat("/", "abs_link", false)).unwrap();
    assert_eq!(st.kind, 'l');
    assert_eq!(
        confined(&mut w, |v| v.readlink("/", "abs_link")).unwrap(),
        "/etc/shadow"
    );
    assert_eq!(
        confined(&mut w, |v| v.read_file("/", "abs_link")),
        Err(Errno::Access)
    );
    confined(&mut w, |v| v.unlink("/", "abs_link")).unwrap();
    // hard link outside the root is EPERM, whichever way it is named, and so is linking the one
    // inside that is really a name for /etc/shadow (not owned by the app)
    for src in [
        "../../etc/shadow",
        "/etc/shadow",
        "hl",
        "../../../etc/shadow",
    ] {
        assert_eq!(
            confined(&mut w, |v| v.link("/", src, "stolen")),
            Err(Errno::Perm),
            "{src}"
        );
    }
    assert!(w.v.resolve("/", "/apps/app1/stolen", false).is_err());
    assert_eq!(w.v.stat("/", "/etc/shadow", true).unwrap().nlink, 2);
    // the canary and shadow are untouched
    assert_eq!(w.v.read_file("/", "/etc/shadow").unwrap(), b"secret");
    // hard link of the app's own file works
    confined(&mut w, |v| v.link("/", "a/file", "a/copy")).unwrap();
}

#[test]
fn every_operation_is_confined() {
    let mut w = world();
    let evil = [
        "../../etc/x",
        "/etc/x",
        "abs_dir_link/x",
        "up_link/x",
        "a/../../x",
    ];
    for p in evil {
        let want_inval = p.starts_with('/');
        let check = |e: Errno| {
            if want_inval {
                assert_eq!(e, Errno::Inval, "{p}")
            } else {
                assert_eq!(e, Errno::Access, "{p}")
            }
        };
        confined(&mut w, |v| {
            check(v.mkdir("/", p, 0o755).unwrap_err());
            // mkdir_p builds absolute paths: refused whatever the spelling
            assert!(v.mkdir_p("/", p, 0o755).is_err());
            check(v.create_file("/", p, 0o644).unwrap_err());
            check(v.write_file("/", p, b"x", false).unwrap_err());
            check(v.read_file("/", p).unwrap_err());
            check(v.truncate("/", p, 0).unwrap_err());
            check(v.touch("/", p).unwrap_err());
            check(v.symlink("t", "/", p).unwrap_err());
            check(v.readlink("/", p).unwrap_err());
            check(v.unlink("/", p).unwrap_err());
            check(v.rmdir("/", p).unwrap_err());
            check(v.rename("/", p, "a/n").unwrap_err());
            check(v.rename("/", "a/file", p).unwrap_err());
            check(v.chmod("/", p, 0o600).unwrap_err());
            check(v.chown("/", p, Some(APP), None).unwrap_err());
            check(v.stat("/", p, true).unwrap_err());
            check(v.split_parent("/", p).unwrap_err());
            assert!(!v.exists("/", p));
            assert!(!v.is_dir("/", p));
            // a link to an existing outside file or from one
            assert!(v.link("/", "a/file", p).is_err());
        });
    }
    // nothing outside changed
    assert!(w.v.resolve("/", "/etc/x", true).is_err());
    assert!(w.v.resolve("/", "/x", true).is_err());
    assert_eq!(w.v.read_file("/", "/etc/canary").unwrap(), b"canary");
    // normal use works
    confined(&mut w, |v| {
        v.mkdir("/", "d", 0o755).unwrap();
        v.write_file("/", "d/x", b"hi", false).unwrap();
        v.rename("/", "d/x", "a/x").unwrap();
        assert_eq!(v.read_file("/", "a/x").unwrap(), b"hi");
        assert_eq!(
            v.read_file("a", "x").unwrap(),
            b"hi",
            "cwd is relative to the root"
        );
        assert_eq!(v.read_file("/a/deep", "../x").unwrap(), b"hi");
        assert_eq!(v.read_file("/a/deep/..", "x").unwrap(), b"hi");
        assert_eq!(
            v.read_file("/..", "a/x"),
            Err(Errno::Access),
            "cwd is beneath too"
        );
        v.unlink("/", "a/x").unwrap();
        v.rmdir("/", "d").unwrap();
    });
    // the confinement is over: ordinary resolution is back
    assert!(w.v.confinement_root().is_none());
    assert!(w.v.cred.is_none());
    assert!(w.v.resolve("/", "/etc/shadow", true).is_ok());
}

#[test]
fn owner_and_mode_rules_of_a_confined_credential() {
    let mut w = world();
    confined(&mut w, |v| {
        for mode in [0o4755, 0o2755, 0o1777, 0o7777, 0o1000] {
            assert_eq!(v.chmod("/", "a/file", mode), Err(Errno::Inval), "{mode:o}");
        }
        v.chmod("/", "a/file", 0o600).unwrap();
        v.chmod("/", "a/file", 0o777).unwrap();
        for (u, g) in [
            (Some(0), None),
            (Some(10_002), None),
            (None, Some(0)),
            (Some(0), Some(0)),
        ] {
            assert_eq!(
                v.chown("/", "a/file", u, g),
                Err(Errno::Perm),
                "{u:?} {g:?}"
            );
        }
        v.chown("/", "a/file", Some(APP), Some(APP)).unwrap();
        // not even a file of someone else that is inside the root
        assert_eq!(v.chmod("/", "hl", 0o666), Err(Errno::Perm));
    });
    let st = w.v.stat("/", "/apps/app1/a/file", true).unwrap();
    assert_eq!((st.uid, st.gid, st.mode), (APP, APP, 0o777));
    // without a credential the mode rule still holds inside a confinement
    let root = w.root;
    let tok = w.v.enter_confinement(root, app()).unwrap();
    w.v.cred = None;
    assert_eq!(w.v.chmod("/", "a/file", 0o4755), Err(Errno::Inval));
    assert_eq!(w.v.chown("/", "a/file", Some(0), None), Err(Errno::Perm));
    w.v.leave_confinement(tok);
}

#[test]
fn the_root_directory_cannot_be_removed_or_moved_while_held() {
    let mut w = world();
    let root = w.root;
    // unheld: privileged code may remove an empty directory... held: refused
    w.v.pin(root).unwrap();
    assert_eq!(w.v.rename("/", "/apps/app1", "/apps/x"), Err(Errno::Perm));
    w.v.mkdir("/", "/apps/other", 0o755).unwrap();
    assert_eq!(
        w.v.rename("/", "/apps/other", "/apps/app1"),
        Err(Errno::Perm)
    );
    w.v.unlink("/", "/apps/app1/hl").unwrap();
    assert_eq!(w.v.rmdir("/", "/apps/app1"), Err(Errno::NotEmpty));
    let e = w.v.mkdir("/", "/apps/empty", 0o755).unwrap();
    w.v.pin(e).unwrap();
    assert_eq!(w.v.rmdir("/", "/apps/empty"), Err(Errno::Perm));
    w.v.unpin(e);
    w.v.rmdir("/", "/apps/empty").unwrap();
    w.v.unpin(root);
    w.v.rename("/", "/apps/app1", "/apps/x").unwrap();
}

#[test]
fn confining_to_a_file_or_a_missing_node_is_refused() {
    let mut w = world();
    let f = w.v.resolve("/", "/etc/canary", true).unwrap();
    assert!(matches!(
        w.v.enter_confinement(f, app()),
        Err(Errno::NotDir)
    ));
    assert!(matches!(
        w.v.enter_confinement(9999, app()),
        Err(Errno::NoEnt)
    ));
    assert!(w.v.confinement_root().is_none() && w.v.cred.is_none());
}

#[test]
fn nested_confinement_is_restored_in_order() {
    let mut w = world();
    let a = w.v.resolve("/", "/apps/app1/a", true).unwrap();
    let root = w.root;
    let outer = w.v.enter_confinement(root, app()).unwrap();
    let inner = w.v.enter_confinement(a, app()).unwrap();
    assert_eq!(w.v.confinement_root(), Some(a));
    assert_eq!(w.v.resolve("/", "..", true), Err(Errno::Access));
    w.v.leave_confinement(inner);
    assert_eq!(w.v.confinement_root(), Some(root));
    assert!(w.v.resolve("/", "a/file", true).is_ok());
    w.v.leave_confinement(outer);
    assert!(w.v.confinement_root().is_none());
}

// ---- model-based randomized test ----

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T {
        &s[self.below(s.len())]
    }
}

const NAMES: [&str; 5] = ["a", "b", "c", "l0", "l1"];

fn rand_path(r: &mut Rng) -> String {
    let n = 1 + r.below(6);
    let mut parts: Vec<&str> = Vec::new();
    for _ in 0..n {
        parts.push(match r.below(10) {
            0 | 1 => "..",
            2 => ".",
            _ => r.pick(&NAMES),
        });
    }
    let mut p = parts.join("/");
    match r.below(12) {
        0 => p.insert(0, '/'),
        1 => p.push('/'),
        2 => p = format!("../{p}"),
        _ => {}
    }
    p
}

fn rand_target(r: &mut Rng) -> String {
    match r.below(8) {
        0 => "/outside/f".to_string(),
        1 => "/etc/shadow".to_string(),
        2 => "/m/a".to_string(),
        3 => "/".to_string(),
        _ => rand_path(r),
    }
}

/// Every inode reachable from root by directory entries (links are not followed).
fn subtree(v: &Vfs, root: Ino) -> BTreeSet<Ino> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(i) = todo.pop() {
        if !seen.insert(i) {
            continue;
        }
        if let Ok(n) = v.node(i)
            && let Kind::Dir { entries, .. } = &n.kind
        {
            todo.extend(entries.values().copied());
        }
    }
    seen
}

fn outside_snapshot(v: &Vfs, inside: &BTreeSet<Ino>) -> Vec<(Ino, String)> {
    (0..4096)
        .filter(|i| !inside.contains(i))
        .filter_map(|i| v.node(i).ok().map(|n| (i, format!("{n:?}"))))
        .collect()
}

fn random_world(r: &mut Rng) -> (Vfs, Ino) {
    let mut v = disk::vfs();
    v.mkdir_p("/", "/etc", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
    v.mkdir_p("/", "/outside/sub", 0o777).unwrap();
    v.write_file("/", "/outside/f", b"o", false).unwrap();
    v.chmod("/", "/outside/f", 0o666).unwrap();
    v.write_file("/", "/outside/sub/g", b"g", false).unwrap();
    v.chmod("/", "/outside/sub/g", 0o666).unwrap();
    let root = v.mkdir_p("/", "/m", 0o755).unwrap();
    v.set_owner(root, APP, APP).unwrap();
    for _ in 0..30 {
        let p = format!("/m/{}", rand_path(r).trim_start_matches(['/', '.']));
        let p = p
            .trim_end_matches('/')
            .replace("/../", "/")
            .replace("/./", "/");
        let made = match r.below(4) {
            0 => v.mkdir("/", &p, 0o755).ok(),
            1 => v.create_file("/", &p, 0o644).ok(),
            _ => {
                let t = rand_target(r);
                v.symlink(&t, "/", &p)
                    .ok()
                    .and_then(|_| v.resolve("/", &p, false).ok())
            }
        };
        if let Some(i) = made {
            v.set_owner(i, APP, APP).unwrap();
        }
    }
    (v, root)
}

#[test]
fn model_based_random_traversal_never_leaves_the_root() {
    let mut positive = 0usize;
    let mut refused = 0usize;
    for seed in 1..=300u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (mut v, root) = random_world(&mut r);
        let tok = v.enter_confinement(root, app()).unwrap();
        for _ in 0..80 {
            let inside = subtree(&v, root);
            let before = outside_snapshot(&v, &inside);
            let p = rand_path(&mut r);
            let cwd = if r.below(4) == 0 {
                format!("/{}", rand_path(&mut r))
            } else {
                "/".to_string()
            };
            let abs_path = p.starts_with('/');
            for follow in [true, false] {
                match v.resolve(&cwd, &p, follow) {
                    Ok(i) => {
                        positive += 1;
                        assert!(
                            inside.contains(&i),
                            "seed {seed}: {cwd:?} {p:?} -> {i} outside"
                        );
                        assert!(!abs_path, "seed {seed}: absolute {p:?} resolved");
                    }
                    Err(e) => {
                        refused += 1;
                        if abs_path {
                            assert_eq!(e, Errno::Inval, "seed {seed}: {p:?}");
                        }
                    }
                }
            }
            if let Ok((parent, name)) = v.split_parent(&cwd, &p) {
                assert!(inside.contains(&parent), "seed {seed}: parent of {p:?}");
                assert!(!name.contains('/') && name != "." && name != "..");
            }
            // a mutating operation: whatever it does, nothing outside changes
            let q = rand_path(&mut r);
            let _ = match r.below(13) {
                0 => v.mkdir(&cwd, &p, 0o755).map(|_| ()),
                1 => v.create_file(&cwd, &p, 0o644).map(|_| ()),
                2 => v.write_file(&cwd, &p, b"zz", r.below(2) == 0),
                3 => v.unlink(&cwd, &p),
                4 => v.rmdir(&cwd, &p),
                5 => v.rename(&cwd, &p, &q),
                6 => v.link(&cwd, &p, &q),
                7 => {
                    let t = rand_target(&mut r);
                    v.symlink(&t, &cwd, &p)
                }
                8 => v.chmod(&cwd, &p, 0o777),
                9 => v.chown(&cwd, &p, Some(APP), None),
                10 => v.truncate(&cwd, &p, 1),
                11 => v.touch(&cwd, &p),
                _ => v.mkdir_p(&cwd, &p, 0o755).map(|_| ()),
            };
            // what was outside is exactly as it was, and every node that exists now and did not
            // before was created inside the root
            let after_inside = subtree(&v, root);
            let after: Vec<(Ino, String)> = outside_snapshot(&v, &inside)
                .into_iter()
                .filter(|(i, _)| before.iter().any(|(b, _)| b == i))
                .collect();
            assert_eq!(
                before, after,
                "seed {seed}: {cwd:?} {p:?} {q:?} changed something outside"
            );
            for (i, _) in outside_snapshot(&v, &inside) {
                assert!(
                    before.iter().any(|(b, _)| *b == i) || after_inside.contains(&i),
                    "seed {seed}: node {i} created outside the root"
                );
            }
        }
        v.leave_confinement(tok);
    }
    assert!(positive > 1000 && refused > 1000, "{positive} {refused}");
}

#[test]
fn plain_paths_inside_resolve_to_the_right_node() {
    // sanity for the model test: it does not pass by refusing everything
    let mut w = world();
    let direct = w.v.resolve("/", "/apps/app1/a/deep", true).unwrap();
    assert_eq!(
        confined(&mut w, |v| v.resolve("/", "a/deep", true)),
        Ok(direct)
    );
    assert_eq!(
        confined(&mut w, |v| v.resolve("/", "a/./deep/", true)),
        Ok(direct)
    );
    assert_eq!(
        confined(&mut w, |v| v.resolve("/", "a/deep/../deep", true)),
        Ok(direct)
    );
    assert_eq!(
        confined(&mut w, |v| v.resolve("a", "deep", true)),
        Ok(direct)
    );
}
