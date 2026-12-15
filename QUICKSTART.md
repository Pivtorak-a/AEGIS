# Your first AEGIS review

Use a fresh directory and an installed [CLI and nextest](docs/installation.md). This walkthrough uses a dependency-free library so the target project needs no package downloads. Git must have a local author identity for commits.

## 1. Create a trusted baseline

```sh
mkdir basket
cd basket
git init -b main
cargo init --lib --name basket --vcs none --offline
cat > src/lib.rs <<'RUST'
//! A tiny shopping basket.

/// Calculate the total in cents.
#[must_use]
pub fn total(price: u32, count: u32) -> u64 {
    u64::from(price) * u64::from(count)
}

#[test]
fn three_items() {
    assert_eq!(total(250, 3), 750);
}
RUST
cat > .gitignore <<'IGNORE'
/target/
/.aegis/reports/
/.aegis/evidence/
/.aegis/tmp/
/.aegis/locks/
/.aegis/worktrees/
IGNORE
cargo generate-lockfile --offline
aegis init
aegis doctor
git add .
git commit -m "Baseline"
aegis validate --strict-clean
aegis status --json
```

The first validation compares against HEAD. Expect exit 0 and an effective status of PASS. A gate such as map freshness may say NOT_APPLICABLE because no map or map requirement exists. Check the report under `.aegis/reports/latest.json`.

## 2. Validate one commit

```sh
echo '// Price is in cents.' >> src/lib.rs
git add src/lib.rs
git commit -m "Clarify the units"
aegis validate --strict-clean --require-base --base-commit HEAD^ --scope 'src/**'
aegis report --verify .aegis/reports/latest.json
```

Here the parent commit is the approved baseline. For a longer branch, use the full SHA of the reviewed ancestor. Omitting the base in that situation can hide committed changes.

## 3. Observe a rejection

Create a file outside the task. This step deliberately leaves a local change.

```sh
echo 'Unplanned note' > note.md
aegis status --json
aegis validate --base-commit HEAD^ --scope 'src/**'
```

The first command after the edit should return exit 3 for a stale report. The next check should return exit 1 and an OUT_OF_SCOPE_WRITE finding. Inspect the file. To keep it, give it its own reviewed commit and explicitly include it in the next task's scope. Avoid broadening a production policy just to obtain a pass.

## 4. Explore

```sh
aegis map
aegis query --symbol total --json
aegis impact --file src/lib.rs --symbol total --json
aegis dashboard --bind 127.0.0.1:8080
```

Open [the local dashboard](http://127.0.0.1:8080) and stop it with Ctrl+C. The map is a new file, so review it before committing. A single-function library may have few affected callers. See [workflows](docs/workflows.md) for running checks against an existing project.
