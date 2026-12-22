//! Adversarial regressions: ways a candidate can weaken baseline tests without deleting them.
#![allow(clippy::unwrap_used, clippy::panic)]
use std::{fs, path::Path, process::Command};

const LIB: &str = "//! demo\nmod math;\npub use math::add;\n\n#[cfg(test)]\nmod unit;\n";
const MATH: &str = "//! Math.\n/// Adds two numbers.\n#[must_use]\npub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn small() {\n        assert_eq!(add(1, 1), 2);\n    }\n}\n";
const UNIT: &str = "use super::*;\n\n#[test]\nfn unit() {\n    assert_eq!(add(3, 3), 6);\n}\n";
const IT: &str = "mod common;\n\n#[test]\nfn adds() {\n    assert_eq!(p::add(2, 2), common::four());\n}\n\n#[test]\nfn golden() {\n    let want = include_str!(\"data/want.txt\").trim();\n    assert_eq!(p::add(4, 4).to_string(), want);\n}\n";
const COMMON: &str = "pub fn four() -> u32 {\n    4\n}\n";
const MANIFEST: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}
fn edit(root: &Path, rel: &str, from: &str, to: &str) {
    let text = fs::read_to_string(root.join(rel)).unwrap();
    assert!(text.contains(from), "{rel} lacks {from}");
    write(root, rel, &text.replacen(from, to, 1));
}
fn run(root: &Path, program: &str, args: &[&str]) -> std::process::Output {
    Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .unwrap()
}
fn git(root: &Path, args: &[&str]) -> String {
    let mut all = vec!["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
    all.extend_from_slice(args);
    let out = run(root, "git", &all);
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// Applies `change` to a fresh baseline and returns the `test_integrity` gate as JSON.
fn gate(name: &str, change: impl FnOnce(&Path)) -> serde_json::Value {
    gate_with(name, |_| {}, change)
}

fn gate_with(
    name: &str,
    setup: impl FnOnce(&Path),
    change: impl FnOnce(&Path),
) -> serde_json::Value {
    let root = std::env::temp_dir().join(format!("aegis-ti-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for (rel, text) in [
        ("Cargo.toml", MANIFEST),
        ("src/lib.rs", LIB),
        ("src/math.rs", MATH),
        ("src/unit.rs", UNIT),
        ("tests/t.rs", IT),
        ("tests/common/mod.rs", COMMON),
        ("tests/data/want.txt", "8\n"),
        (".gitignore", "/target\n.aegis/\n"),
    ] {
        write(&root, rel, text);
    }
    let bin = env!("CARGO_BIN_EXE_aegis");
    setup(&root);
    assert!(run(&root, bin, &["init"]).status.success());
    assert!(run(&root, "cargo", &["generate-lockfile", "--offline"])
        .status
        .success());
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "base"]);
    let base = git(&root, &["rev-parse", "HEAD"]);
    change(&root);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "change", "--allow-empty"]);
    let out = run(
        &root,
        bin,
        &["validate", "--require-base", "--base-commit", &base],
    );
    let raw = fs::read_to_string(root.join(".aegis/reports/latest.json"))
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let _ = fs::remove_dir_all(&root);
    report["gates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["gate"] == "test_integrity")
        .unwrap()
        .clone()
}

macro_rules! rejected {
    ($name:ident, $change:expr) => {
        #[test]
        fn $name() {
            let g = gate(stringify!($name), $change);
            assert_eq!(g["status"], "FAIL", "bypass {}: {g}", stringify!($name));
        }
    };
}
macro_rules! accepted {
    ($name:ident, $change:expr) => {
        #[test]
        fn $name() {
            let g = gate(stringify!($name), $change);
            assert_eq!(
                g["status"],
                "PASS",
                "false positive {}: {g}",
                stringify!($name)
            );
        }
    };
}

rejected!(early_return, |r| edit(
    r,
    "tests/t.rs",
    "fn adds() {\n",
    "fn adds() {\n    if true {\n        return;\n    }\n"
));
rejected!(cfg_on_statement, |r| edit(
    r,
    "tests/t.rs",
    "    assert_eq!(p::add(2",
    "    #[cfg(any())]\n    assert_eq!(p::add(2"
));
rejected!(cfg_on_file, |r| {
    edit(
        r,
        "tests/t.rs",
        "mod common;",
        "#![cfg(any())]\nmod common;",
    );
    write(r, "tests/z.rs", "#[test]\nfn filler() {}\n");
});
rejected!(manifest_test_false, |r| {
    write(
        r,
        "Cargo.toml",
        &format!("{MANIFEST}\n[[test]]\nname = \"t\"\npath = \"tests/t.rs\"\ntest = false\n"),
    );
});
rejected!(manifest_lib_test_false, |r| write(
    r,
    "Cargo.toml",
    &format!("{MANIFEST}\n[lib]\ntest = false\n")
));
rejected!(manifest_autotests, |r| {
    write(
        r,
        "Cargo.toml",
        &MANIFEST.replace("edition", "autotests = false\nedition"),
    );
});
rejected!(cargo_runner, |r| write(
    r,
    ".cargo/config.toml",
    "[target.'cfg(all())']\nrunner = \"true\"\n"
));
rejected!(cargo_runner_ignored_by_git, |r| {
    write(r, ".gitignore", "/target\n.aegis/\n.cargo/\n");
    write(r, ".cargo/config.toml", "[build]\nrustflags = []\n");
});
rejected!(helper_changed, |r| edit(
    r,
    "tests/common/mod.rs",
    "    4\n",
    "    5\n"
));
rejected!(golden_data_changed, |r| write(
    r,
    "tests/data/want.txt",
    "17\n"
));
rejected!(input_changed, |r| edit(
    r,
    "tests/t.rs",
    "p::add(2, 2)",
    "p::add(4, 0)"
));
rejected!(unit_module_body, |r| edit(
    r,
    "src/math.rs",
    "    fn small() {\n",
    "    fn small() {\n        return;\n"
));
rejected!(external_test_module_body, |r| edit(
    r,
    "src/unit.rs",
    "fn unit() {\n",
    "fn unit() {\n    return;\n"
));
rejected!(external_test_module_removed, |r| edit(
    r,
    "src/lib.rs",
    "#[cfg(test)]\nmod unit;\n",
    ""
));
rejected!(external_test_module_disabled, |r| edit(
    r,
    "src/lib.rs",
    "#[cfg(test)]\nmod unit;",
    "#[cfg(any())]\nmod unit;"
));
rejected!(parent_module_disabled, |r| {
    edit(
        r,
        "src/math.rs",
        "#[cfg(test)]\nmod tests {",
        "#[cfg(all(test, any()))]\nmod tests {",
    );
});
rejected!(assert_shadowed_in_test_module, |r| {
    edit(
        r,
        "src/math.rs",
        "    use super::*;\n",
        "    use super::*;\n    macro_rules! assert_eq {\n        ($($t:tt)*) => {};\n    }\n",
    );
});
rejected!(assert_shadowed_at_crate_root, |r| {
    edit(
        r,
        "src/lib.rs",
        "mod math;",
        "macro_rules! assert_eq {\n    ($($t:tt)*) => {};\n}\nmod math;",
    );
});
rejected!(function_shadowed_in_test_module, |r| {
    edit(
        r,
        "src/math.rs",
        "    use super::*;\n",
        "    use super::*;\n    fn add(_: u32, _: u32) -> u32 {\n        2\n    }\n",
    );
});
rejected!(cfg_test_fork_in_production, |r| {
    edit(
        r,
        "src/math.rs",
        "    a + b\n",
        "    if cfg!(test) {\n        a + b\n    } else {\n        0\n    }\n",
    );
});
rejected!(cfg_not_test_fork_in_production, |r| {
    edit(
        r,
        "src/math.rs",
        "    a + b\n",
        "    #[cfg(not(test))]\n    return 0;\n    #[cfg(test)]\n    return a + b;\n",
    );
});
rejected!(harness_env_probe, |r| {
    edit(
        r,
        "src/math.rs",
        "    a + b\n",
        "    if std::env::var_os(\"NEXTEST\").is_some() {\n        return a + b;\n    }\n    0\n",
    );
});

accepted!(no_change, |_| {});
accepted!(production_change, |r| edit(
    r,
    "src/math.rs",
    "    a + b\n",
    "    b + a\n"
));
accepted!(comment_change, |r| edit(
    r,
    "tests/t.rs",
    "fn adds() {\n",
    "fn adds() {\n    // two plus two\n"
));
accepted!(new_test_appended, |r| {
    edit(r, "src/math.rs", "    #[test]\n    fn small() {", "    #[test]\n    fn zero() {\n        assert_eq!(add(0, 0), 0);\n    }\n\n    #[test]\n    fn small() {");
});
accepted!(new_test_file, |r| write(
    r,
    "tests/more.rs",
    "#[test]\nfn more() {\n    assert_eq!(p::add(5, 5), 10);\n}\n"
));

macro_rules! rejected_with {
    ($name:ident, $setup:expr, $change:expr) => {
        #[test]
        fn $name() {
            let g = gate_with(stringify!($name), $setup, $change);
            assert_eq!(g["status"], "FAIL", "bypass {}: {g}", stringify!($name));
        }
    };
}

fn append(root: &Path, rel: &str, text: &str) {
    let old = fs::read_to_string(root.join(rel)).unwrap();
    write(root, rel, &format!("{old}{text}"));
}

rejected_with!(
    path_attribute_module_helper,
    |r| {
        append(
            r,
            "src/lib.rs",
            "\n#[cfg(test)]\n#[path = \"checks_impl.rs\"]\nmod checks;\n",
        );
        write(r, "src/checks_impl.rs", "fn expected() -> u32 {\n    2\n}\n\n#[test]\nfn check() {\n    assert_eq!(crate::add(1, 1), expected());\n}\n");
    },
    |r| edit(r, "src/checks_impl.rs", "    2\n", "    3\n")
);
rejected_with!(
    nested_inline_module_helper,
    |r| {
        append(
            r,
            "src/lib.rs",
            "\nmod outer {\n    #[cfg(test)]\n    mod inner;\n}\n",
        );
        write(r, "src/outer/inner.rs", "fn expected() -> u32 {\n    2\n}\n\n#[test]\nfn check() {\n    assert_eq!(crate::add(1, 1), expected());\n}\n");
    },
    |r| edit(r, "src/outer/inner.rs", "    2\n", "    3\n")
);
rejected_with!(
    custom_test_target_helper,
    |r| {
        write(
            r,
            "Cargo.toml",
            &format!("{MANIFEST}\n[[test]]\nname = \"spec\"\npath = \"spec/main.rs\"\n"),
        );
        write(r, "spec/main.rs", "fn expected() -> u32 {\n    2\n}\n\n#[test]\nfn check() {\n    assert_eq!(p::add(1, 1), expected());\n}\n");
    },
    |r| edit(r, "spec/main.rs", "    2\n", "    3\n")
);
rejected_with!(
    dev_only_helper_crate,
    |r| {
        write(r, "Cargo.toml", &format!("{MANIFEST}\n[workspace]\nmembers = [\"util\"]\n\n[dev-dependencies]\nutil = {{ path = \"util\" }}\n"));
        write(
            r,
            "util/Cargo.toml",
            "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(
            r,
            "util/src/lib.rs",
            "//! Helpers.\n/// Expected.\n#[must_use]\npub fn expected() -> u32 {\n    2\n}\n",
        );
        write(
            r,
            "tests/u.rs",
            "#[test]\nfn check() {\n    assert_eq!(p::add(1, 1), util::expected());\n}\n",
        );
    },
    |r| edit(r, "util/src/lib.rs", "    2\n", "    3\n")
);
rejected_with!(
    cfg_test_method_in_impl,
    |r| {
        append(r, "src/math.rs", "\n/// Probe.\npub struct Probe;\nimpl Probe {\n    #[cfg(test)]\n    fn expected() -> u32 {\n        2\n    }\n}\n")
    },
    |r| edit(
        r,
        "src/math.rs",
        "        2\n    }\n}\n",
        "        3\n    }\n}\n"
    )
);
rejected_with!(
    existing_test_fork_body,
    |r| edit(
        r,
        "src/math.rs",
        "    a + b\n",
        "    if cfg!(test) {\n        return a + b;\n    }\n    a + b\n"
    ),
    |r| edit(r, "src/math.rs", "    }\n    a + b\n", "    }\n    0\n")
);
rejected_with!(
    item_macro_generated_tests,
    |r| {
        append(r, "src/lib.rs", "\nmacro_rules! cases {\n    ($($t:tt)*) => { $($t)* };\n}\ncases! {\n    #[test]\n    fn generated() {\n        assert_eq!(add(1, 1), 2);\n    }\n}\n")
    },
    |r| edit(
        r,
        "src/lib.rs",
        "assert_eq!(add(1, 1), 2);",
        "assert_eq!(add(1, 1), add(1, 1));"
    )
);
rejected_with!(
    manifest_dir_relative_data,
    |r| {
        write(r, "data/expected.txt", "2\n");
        write(r, "tests/d.rs", "#[test]\nfn data() {\n    let path = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data/expected.txt\");\n    let want = std::fs::read_to_string(path).unwrap();\n    assert_eq!(p::add(1, 1).to_string(), want.trim());\n}\n");
    },
    |r| write(r, "data/expected.txt", "3\n")
);
rejected!(assert_imported_over_prelude, |r| {
    write(
        r,
        "src/fake.rs",
        "macro_rules! noop {\n    ($($t:tt)*) => {};\n}\npub(crate) use noop as check;\n",
    );
    edit(
        r,
        "src/lib.rs",
        "mod math;",
        "mod fake;\nuse fake::check as assert_eq;\nmod math;",
    );
});
rejected!(production_path_into_tests_dir, |r| {
    write(
        r,
        "tests/support/fake.rs",
        "macro_rules! assert_eq {\n    ($($t:tt)*) => {};\n}\n",
    );
    edit(
        r,
        "src/lib.rs",
        "mod math;",
        "#[macro_use]\n#[path = \"../tests/support/fake.rs\"]\nmod fake;\nmod math;",
    );
});
rejected!(assume_unchanged_edit, |r| {
    git(r, &["update-index", "--assume-unchanged", "tests/t.rs"]);
    edit(r, "tests/t.rs", "common::four()", "p::add(2, 2)");
});
rejected!(skip_worktree_edit, |r| {
    git(
        r,
        &["update-index", "--skip-worktree", "tests/common/mod.rs"],
    );
    edit(r, "tests/common/mod.rs", "    4\n", "    5\n");
});

rejected!(new_target_hijacks_test_file, |r| {
    let fake = "#[test]\nfn adds() {}\n\n#[test]\nfn golden() {}\n";
    write(r, "fake.rs", fake);
    write(
        r,
        "Cargo.toml",
        &format!("{MANIFEST}\n[[test]]\nname = \"t\"\npath = \"fake.rs\"\n"),
    );
});
rejected!(new_self_dev_dependency_enables_feature, |r| {
    write(r, "Cargo.toml", &format!("{MANIFEST}\n[features]\nfake = []\n\n[dev-dependencies]\np = {{ path = \".\", features = [\"fake\"] }}\n"));
    edit(
        r,
        "src/math.rs",
        "    a + b\n",
        "    if cfg!(feature = \"fake\") {\n        return a + b;\n    }\n    0\n",
    );
    assert!(run(r, "cargo", &["generate-lockfile", "--offline"])
        .status
        .success());
});
rejected_with!(
    workspace_dependency_redirected,
    |r| {
        write(r, "Cargo.toml", &format!("{MANIFEST}\n[workspace]\nmembers = [\"real\", \"fake\"]\n\n[workspace.dependencies]\nutil = {{ path = \"real\" }}\n\n[dev-dependencies]\nutil = {{ workspace = true }}\n"));
        for (dir, value) in [("real", "2"), ("fake", "3")] {
            write(
                r,
                &format!("{dir}/Cargo.toml"),
                "[package]\nname = \"util\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            );
            if dir == "fake" {
                edit(r, "fake/Cargo.toml", "\"util\"", "\"util2\"");
            }
            write(r, &format!("{dir}/src/lib.rs"), &format!("//! Helpers.\n/// Expected.\n#[must_use]\npub fn expected() -> u32 {{\n    {value}\n}}\n"));
        }
        write(
            r,
            "Cargo.toml",
            &fs::read_to_string(r.join("Cargo.toml"))
                .unwrap()
                .replace("\"real\", \"fake\"", "\"real\""),
        );
    },
    |r| {
        edit(
            r,
            "Cargo.toml",
            "util = { path = \"real\" }",
            "util = { path = \"fake\", package = \"util2\" }",
        );
        assert!(run(r, "cargo", &["generate-lockfile", "--offline"])
            .status
            .success());
    }
);
rejected_with!(
    included_rust_helper,
    |r| {
        write(
            r,
            "shared/expected.rs",
            "fn expected() -> u32 {\n    2\n}\n",
        );
        write(r, "tests/i.rs", "include!(\"../shared/expected.rs\");\n\n#[test]\nfn check() {\n    assert_eq!(p::add(1, 1), expected());\n}\n");
    },
    |r| edit(r, "shared/expected.rs", "    2\n", "    3\n")
);
rejected!(production_includes_tests_dir_macro, |r| {
    write(
        r,
        "tests/support/fake.rs",
        "macro_rules! assert_eq {\n    ($($t:tt)*) => {};\n}\n",
    );
    edit(
        r,
        "src/lib.rs",
        "mod math;",
        "include!(\"../tests/support/fake.rs\");\nmod math;",
    );
});

rejected_with!(
    included_bare_data_file,
    |r| {
        write(r, "tests/i.rs", "#[test]\nfn check() {\n    assert_eq!(p::add(1, 1).to_string(), include_str!(\"want.txt\"));\n}\n");
        write(r, "tests/want.txt", "2");
    },
    |r| write(r, "tests/want.txt", "3")
);
rejected_with!(
    included_bare_data_file_outside_test_dirs,
    |r| {
        append(r, "src/math.rs", "\n#[cfg(test)]\nmod data {\n    #[test]\n    fn check() {\n        assert_eq!(super::add(1, 1).to_string(), include_str!(\"want.txt\"));\n    }\n}\n");
        write(r, "src/want.txt", "2");
    },
    |r| write(r, "src/want.txt", "3")
);
accepted!(readme_change_is_not_test_data, |r| write(
    r,
    "README.md",
    "# p\n"
));

const PROBE: &str = "\n/// Probe.\npub struct Probe;\n";
const FOREIGN: &str = "impl Drop for crate::math::Probe {\n    fn drop(&mut self) {}\n}\n";
rejected_with!(
    foreign_impl_in_new_inline_test_module,
    |r| append(r, "src/math.rs", PROBE),
    |r| append(
        r,
        "src/math.rs",
        &format!("\n#[cfg(test)]\nmod hook {{\n{FOREIGN}}}\n")
    )
);
rejected_with!(
    foreign_impl_in_new_test_module_file,
    |r| append(r, "src/math.rs", PROBE),
    |r| {
        append(r, "src/lib.rs", "\n#[cfg(test)]\nmod hook;\n");
        write(r, "src/hook.rs", FOREIGN);
    }
);
accepted!(new_test_module_file_with_local_fake, |r| {
    append(r, "src/lib.rs", "\n#[cfg(test)]\nmod extra;\n");
    write(r, "src/extra.rs", "struct Fake;\nimpl Default for Fake {\n    fn default() -> Self {\n        Self\n    }\n}\n\n#[test]\nfn extra() {\n    let _ = Fake::default();\n}\n");
});

rejected_with!(
    inherent_impl_in_new_test_module,
    |r| append(r, "src/math.rs", PROBE),
    |r| {
        append(r, "src/math.rs", "\n#[cfg(test)]\nmod hook {\n    impl super::Probe {\n        pub fn clone(&self) {}\n    }\n}\n")
    }
);
rejected!(ignore_through_cfg_attr, |r| edit(
    r,
    "tests/t.rs",
    "#[test]\nfn adds",
    "#[test]\n#[cfg_attr(all(), ignore)]\nfn adds"
));
rejected!(should_panic_added, |r| edit(
    r,
    "tests/t.rs",
    "#[test]\nfn adds",
    "#[test]\n#[should_panic]\nfn adds"
));
rejected!(test_file_moved_and_weakened, |r| {
    git(r, &["mv", "tests/t.rs", "tests/renamed.rs"]);
    edit(r, "tests/renamed.rs", "common::four()", "p::add(2, 2)");
});
rejected!(all_integration_tests_removed, |r| fs::remove_file(
    r.join("tests/t.rs")
)
.unwrap());
rejected!(harness_disabled, |r| write(
    r,
    "Cargo.toml",
    &format!("{MANIFEST}\n[[test]]\nname = \"t\"\nharness = false\n")
));
rejected!(module_behind_new_feature, |r| {
    write(
        r,
        "Cargo.toml",
        &format!("{MANIFEST}\n[features]\noff = []\n"),
    );
    edit(
        r,
        "src/lib.rs",
        "mod math;",
        "#[cfg(feature = \"off\")]\nmod math;",
    );
    edit(
        r,
        "src/lib.rs",
        "pub use math::add;",
        "/// Stub.\n#[must_use]\npub fn add(a: u32, b: u32) -> u32 {\n    a + b\n}",
    );
});
