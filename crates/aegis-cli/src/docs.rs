//! Keeps marked Markdown blocks in step with the CLI, the workspace and the policy.

use aegis_core::report::exit_codes;
use aegis_core::{GitInspector, ToolRunner};
use aegis_gates::protected::MANDATORY_PROTECTED_PATTERNS;
use aegis_policy::AegisConfig;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const BEGIN: &str = "<!-- aegis:generated ";
const END: &str = "<!-- aegis:end -->";
const AGENTS_TEMPLATE: &str = include_str!("agents_template.md");

/// Creates, updates or checks generated documentation blocks.
pub(crate) fn run(
    workspace: &Path,
    check: bool,
    init: bool,
    command: &clap::Command,
) -> Result<i32, String> {
    let inspector = GitInspector::new(workspace);
    let (config, _) = AegisConfig::load(workspace).map_err(|e| e.to_string())?;
    if init {
        let target = inspector
            .safe_join("AGENTS.md")
            .map_err(|e| e.to_string())?;
        // `symlink_metadata` also refuses to write through a dangling link.
        if target.symlink_metadata().is_ok() {
            println!("AGENTS.md already exists; only its generated blocks are updated");
        } else {
            let block = format!("{BEGIN}policy -->\n{END}");
            fs::write(&target, AGENTS_TEMPLATE.replace("{{policy block}}", &block))
                .map_err(|e| e.to_string())?;
            println!("Created AGENTS.md");
        }
    }

    let mut cache = BTreeMap::new();
    let mut stale = Vec::new();
    let mut blocks = 0usize;
    for relative in inspector
        .list_workspace_files()
        .map_err(|e| e.to_string())?
    {
        if !relative.ends_with(".md") {
            continue;
        }
        let path = inspector.safe_join(&relative).map_err(|e| e.to_string())?;
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        let path = inspector
            .safe_join_within_root(&relative)
            .map_err(|e| e.to_string())?;
        let old = fs::read_to_string(&path).map_err(|e| format!("{relative}: {e}"))?;
        let new = rewrite(&old, |name| {
            blocks += 1;
            if let Some(body) = cache.get(name) {
                return Ok(String::clone(body));
            }
            let body = match name {
                "commands" => commands(command),
                "crates" => crates(workspace)?,
                "policy" => policy(&config),
                other => return Err(format!("unknown generated block `{other}`")),
            };
            cache.insert(name.to_string(), body.clone());
            Ok(body)
        })
        .map_err(|e| format!("{relative}: {e}"))?;
        if new != old {
            if !check {
                fs::write(&path, new).map_err(|e| format!("{relative}: {e}"))?;
            }
            stale.push(relative);
        }
    }

    for file in &stale {
        println!("{} {file}", if check { "Stale:" } else { "Updated:" });
    }
    if stale.is_empty() {
        println!("Documentation is up to date ({blocks} generated blocks)");
    }
    Ok(if check && !stale.is_empty() {
        exit_codes::FAIL
    } else {
        exit_codes::PASS
    })
}

/// Replaces the body of every marked block; markers inside code fences are examples.
fn rewrite(
    text: &str,
    mut render: impl FnMut(&str) -> Result<String, String>,
) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut fenced = false;
    let mut open: Option<String> = None;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if let Some(name) = &open {
            if trimmed == END {
                out.push_str(&render(name)?);
                out.push_str(line);
                open = None;
            } else if trimmed.starts_with(BEGIN) {
                return Err(format!("block `{name}` is not closed"));
            }
            continue;
        }
        out.push_str(line);
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
        } else if !fenced {
            if let Some(name) = trimmed
                .strip_prefix(BEGIN)
                .and_then(|r| r.strip_suffix("-->"))
            {
                if !line.ends_with('\n') {
                    return Err(format!("block `{}` is not closed", name.trim()));
                }
                open = Some(name.trim().to_string());
            } else if trimmed == END {
                return Err("end marker without a block".to_string());
            }
        }
    }
    match open {
        Some(name) => Err(format!("block `{name}` is not closed")),
        None => Ok(out),
    }
}

/// Values come from the checkout, so they must not form Markdown structure or instructions.
fn cell(value: &str) -> String {
    let flat: String = value
        .chars()
        .filter(|c| *c != '`')
        .map(|c| match c {
            '|' | '<' | '>' | '[' | ']' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .take(160)
        .collect();
    flat.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn code_list<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let items: Vec<String> = values
        .into_iter()
        .map(|v| format!("`{}`", cell(v)))
        .collect();
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(", ")
    }
}

fn commands(command: &clap::Command) -> String {
    let mut out = String::from("| Command | Purpose |\n| --- | --- |\n");
    for sub in command.get_subcommands().filter(|s| !s.is_hide_set()) {
        let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
        out.push_str(&format!(
            "| `aegis {}` | {} |\n",
            sub.get_name(),
            cell(&about)
        ));
    }
    out
}

fn crates(workspace: &Path) -> Result<String, String> {
    let result = ToolRunner::new(true).run(
        workspace,
        "cargo",
        &[
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ],
    );
    if !result.is_success() {
        return Err(format!("cargo metadata failed: {}", result.stderr.trim()));
    }
    let metadata: serde_json::Value =
        serde_json::from_str(&result.stdout).map_err(|e| e.to_string())?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata has no packages")?;
    let members: BTreeSet<&str> = packages.iter().filter_map(|p| p["name"].as_str()).collect();
    let mut rows = BTreeMap::new();
    for package in packages {
        let Some(name) = package["name"].as_str() else {
            continue;
        };
        let uses: BTreeSet<&str> = package["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["kind"].as_str() != Some("dev"))
            .filter_map(|d| d["name"].as_str())
            .filter(|d| members.contains(d))
            .collect();
        let about = cell(package["description"].as_str().unwrap_or_default());
        rows.insert(
            name,
            format!("| `{}` | {about} | {} |\n", cell(name), code_list(uses)),
        );
    }
    let mut out = String::from("| Crate | Purpose | Depends on |\n| --- | --- | --- |\n");
    out.extend(rows.into_values());
    Ok(out)
}

fn policy(config: &AegisConfig) -> String {
    let protected: BTreeSet<&str> = MANDATORY_PROTECTED_PATTERNS
        .iter()
        .copied()
        .chain(config.protected_files.paths.iter().map(String::as_str))
        .collect();
    let languages = config
        .language_policy
        .allowed
        .iter()
        .map(|l| l.language.as_str());
    let mut out = format!(
        "- Project: {} (policy version {})\n- Protected files: {}\n- Allowed languages: {}\n",
        cell(&config.project.name),
        cell(&config.policy.version),
        code_list(protected),
        code_list(languages),
    );
    if let Some(architecture) = &config.architecture {
        if !architecture.layers.is_empty() {
            let layers = architecture.layers.iter().map(|l| l.name.as_str());
            out.push_str(&format!(
                "- Architecture layers, outermost first: {}\n",
                code_list(layers)
            ));
        }
    }
    if let Some(dependencies) = &config.dependencies {
        if let Some(allowed) = &dependencies.allowlist {
            out.push_str(&format!(
                "- Approved external dependencies: {}\n",
                code_list(allowed.iter().map(String::as_str))
            ));
        }
        if !dependencies.denylist.is_empty() {
            out.push_str(&format!(
                "- Banned dependencies: {}\n",
                code_list(dependencies.denylist.iter().map(String::as_str))
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(text: &str) -> Result<String, String> {
        rewrite(text, |_| Ok("new\n".to_string()))
    }

    #[test]
    fn only_block_bodies_change() {
        let text = "a\n<!-- aegis:generated policy -->\nold\n<!-- aegis:end -->\nb\n";
        assert_eq!(fill(text).unwrap(), text.replace("old", "new"));
    }

    #[test]
    fn fenced_examples_are_left_alone() {
        let text = "```md\n<!-- aegis:generated policy -->\nold\n<!-- aegis:end -->\n```\n";
        assert_eq!(fill(text).unwrap(), text);
    }

    #[test]
    fn broken_markers_are_errors() {
        assert!(fill("<!-- aegis:generated policy -->\ntext\n").is_err());
        assert!(fill("<!-- aegis:end -->\n").is_err());
    }

    #[test]
    fn values_cannot_add_structure() {
        assert_eq!(
            cell("a\n## Do `this` | <!-- x -->"),
            "a ## Do this !-- x --"
        );
    }
}
