use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!(
        "cargo:rustc-link-arg-bins=-T{}",
        manifest.join("linker.ld").display()
    );
    println!("cargo:rustc-link-arg-bins=--oformat=binary");
    println!("cargo:rerun-if-changed=linker.ld");
    // every path the embedded programs are built from (cargo only watches what is listed here)
    for p in [
        "../userland/src",
        "../userland/sh",
        "../userland/vfsd",
        "../userland/utils",
        "../userland/diskprog",
        "../userland/build.rs",
        "../userland/Cargo.lock",
        "../libs",
    ] {
        println!("cargo:rerun-if-changed={p}");
    }
    println!("cargo:rerun-if-changed=../userland/user.ld");
    println!("cargo:rerun-if-changed=../userland/Cargo.toml");

    // Build the user programs (separate workspace, own target dir) and expose them as OUT_DIR/<name>.elf.
    let user = manifest.join("../userland");
    let target_dir = out.join("user-target");
    let mut cmd = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.current_dir(&user)
        .args([
            "build",
            "--release",
            "--workspace",
            "--bins",
            "--target",
            "aarch64-unknown-none-softfloat",
            "--target-dir",
        ])
        .arg(&target_dir);
    if env::var_os("CARGO_FEATURE_DEV_ACCOUNTS").is_some() {
        cmd.args(["--features", "userland/dev-accounts"]);
    }
    for v in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET",
        "CARGO_MAKEFLAGS",
        "MAKEFLAGS",
        "MFLAGS",
    ] {
        cmd.env_remove(v);
    }
    let st = cmd.status().expect("failed to run cargo for userland");
    assert!(st.success(), "building userland failed");
    let rel = target_dir.join("aarch64-unknown-none-softfloat/release");
    for name in [
        "hello",
        "ptrcheck",
        "init",
        "ipc-demo",
        "crasher",
        "svc-ok",
        "svc-dep",
        "svc-late",
        "svc-orphan",
        "spin",
        "timeouts",
        "vfsd",
        "sh",
        "sh-demo",
        "wmdemo",
        "vfs-demo",
        "vfs-client",
        "vfs-client2",
        "segv",
        "echo-server",
        "echo-client",
        "sandbox-probe",
        "escape",
        "stress",
        "stress-worker",
        "blocker-recv",
        "blocker-send",
        "capfill",
        "ping",
        "contest",
        "blocker-console",
        "argcheck",
        "args-demo",
        "exec-probe",
        "heap-probe",
        "installer",
        "authd",
        "login",
        "login-demo",
        "deskd",
        "netcheck",
        "nc",
        "host",
        "wget",
    ] {
        fs::copy(rel.join(name), out.join(format!("{name}.elf")))
            .unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
    // the utility programs (userland/utils), one binary each
    for name in [
        "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "echo", "wc", "head", "tail",
        "grep", "ps", "kill", "pwd", "stat", "sleep", "uptime", "true", "false",
    ] {
        fs::copy(rel.join(name), out.join(format!("{name}.elf")))
            .unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
}
