//! Shared Linux namespace profile for owner-launched jobs and the compiler.
use std::process::{Command, Stdio};
pub(crate) fn isolated() -> Command {
    let mut c = Command::new("/usr/bin/timeout");
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .current_dir("/")
        .stdin(Stdio::null())
        .args([
            "-k",
            "2",
            "45",
            "/usr/bin/prlimit",
            "--as=2147483648",
            "--cpu=30",
            "--nproc=64",
            "--fsize=67108864",
            "--nofile=128",
            "--core=0",
            "--",
            "/usr/bin/bwrap",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-ipc",
            "--unshare-net",
            "--new-session",
            "--die-with-parent",
            "--perms",
            "0755",
            "--dir",
            "/usr",
            "--ro-bind",
            "/usr/bin",
            "/usr/bin",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind",
            "/usr/lib64",
            "/usr/lib64",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "67108864",
            "--perms",
            "1777",
            "--tmpfs",
            "/tmp",
        ]);
    c
}

pub(crate) fn drop_to(c: &mut Command, uid: u32) -> &mut Command {
    c.args([
        "--",
        "/usr/bin/setpriv",
        "--reuid",
        &uid.to_string(),
        "--regid",
        &uid.to_string(),
        "--clear-groups",
        "--bounding-set=-all",
        "--no-new-privs",
        "--",
    ])
}
