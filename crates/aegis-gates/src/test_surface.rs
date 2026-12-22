//! Static view of everything that decides what a baseline test checks.

use aegis_core::GateFinding;
use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{Attribute, File, Item, ItemFn, Macro};

/// Macro names whose redefinition would silently change what a test asserts.
const ASSERT_NAMES: [&str; 9] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "matches",
    "panic",
    "include_str",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestSignature {
    ignored: bool,
    should_panic: Option<String>,
    assertions: Vec<String>,
    cfg_attrs: Vec<String>,
}

#[derive(Debug, Clone)]
struct Entry {
    scope: String,
    label: String,
    tokens: String,
    test: Option<TestSignature>,
}

/// Parses `source` with doc comments removed, so documentation edits never count.
pub(crate) fn parse(source: &str) -> Option<File> {
    struct StripDocs;
    fn strip(attrs: &mut Vec<Attribute>) {
        attrs.retain(|a| !a.path().is_ident("doc"));
    }
    impl VisitMut for StripDocs {
        fn visit_file_mut(&mut self, node: &mut File) {
            strip(&mut node.attrs);
            visit_mut::visit_file_mut(self, node);
        }
        fn visit_item_fn_mut(&mut self, node: &mut ItemFn) {
            strip(&mut node.attrs);
            visit_mut::visit_item_fn_mut(self, node);
        }
        fn visit_item_mod_mut(&mut self, node: &mut syn::ItemMod) {
            strip(&mut node.attrs);
            visit_mut::visit_item_mod_mut(self, node);
        }
    }
    let mut file = syn::parse_file(source).ok()?;
    StripDocs.visit_file_mut(&mut file);
    Some(file)
}

/// Whether any `cfg`/`cfg_attr` attribute mentions the `test` predicate.
pub(crate) fn is_test_gated(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        (a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
            && mentions(&a.meta.to_token_stream().to_string(), "test")
    })
}

fn mentions(tokens: &str, word: &str) -> bool {
    tokens
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == word)
}

fn enters_test_dir(tokens: &str) -> bool {
    tokens.contains("tests/") || tokens.contains("benches/")
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|s| s.ident == "test" || s.ident == "rstest")
    })
}

fn cfg_strings(attrs: &[Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
        .map(|a| a.to_token_stream().to_string())
        .collect()
}

fn signature(node: &ItemFn, inherited: &[String]) -> TestSignature {
    #[derive(Default)]
    struct Assertions(Vec<String>);
    impl<'ast> Visit<'ast> for Assertions {
        fn visit_macro(&mut self, node: &'ast Macro) {
            if let Some(s) = node.path.segments.last() {
                let name = s.ident.to_string();
                if ASSERT_NAMES.contains(&name.as_str()) {
                    self.0.push(format!("{name}!({})", node.tokens));
                }
            }
            visit::visit_macro(self, node);
        }
    }
    let mut assertions = Assertions::default();
    assertions.visit_block(&node.block);
    let mut cfg_attrs = inherited.to_vec();
    cfg_attrs.extend(cfg_strings(&node.attrs));
    TestSignature {
        ignored: node.attrs.iter().any(|a| a.path().is_ident("ignore")),
        should_panic: node
            .attrs
            .iter()
            .find(|a| a.path().is_ident("should_panic"))
            .map(|a| a.to_token_stream().to_string()),
        assertions: assertions.0,
        cfg_attrs,
    }
}

/// Collects entries. Outside test context only test-gated items and tests are tracked.
fn collect(items: &[Item], scope: &str, cfg: &[String], in_test: bool, out: &mut Vec<Entry>) {
    for item in items {
        let attrs = item_attrs(item);
        let gated = is_test_gated(attrs);
        match item {
            Item::Mod(module) => {
                let inner = format!("{scope}{}::", module.ident);
                let mut chain = cfg.to_vec();
                chain.extend(cfg_strings(attrs));
                if let Some((_, children)) = &module.content {
                    if in_test || gated {
                        let header = attrs.iter().map(|a| a.to_token_stream().to_string());
                        out.push(Entry {
                            scope: scope.to_string(),
                            label: format!("mod {}", module.ident),
                            tokens: format!("{} mod {}", header.collect::<String>(), module.ident),
                            test: None,
                        });
                    }
                    collect(children, &inner, &chain, in_test || gated, out);
                } else if in_test || gated {
                    out.push(Entry {
                        scope: scope.to_string(),
                        label: format!("mod {}", module.ident),
                        tokens: item.to_token_stream().to_string(),
                        test: None,
                    });
                }
            }
            Item::Fn(function) if has_test_attr(attrs) => out.push(Entry {
                scope: scope.to_string(),
                label: function.sig.ident.to_string(),
                tokens: item.to_token_stream().to_string(),
                test: Some(signature(function, cfg)),
            }),
            Item::Impl(block) if !in_test && !gated => {
                for member in &block.items {
                    if let syn::ImplItem::Fn(method) = member {
                        if is_test_gated(&method.attrs) {
                            let tokens = member.to_token_stream().to_string();
                            out.push(Entry {
                                scope: format!("{scope}{}::", block.self_ty.to_token_stream()),
                                label: method.sig.ident.to_string(),
                                tokens,
                                test: None,
                            });
                        }
                    }
                }
            }
            _ if in_test || gated || generates_tests(item) => {
                let tokens = item.to_token_stream().to_string();
                out.push(Entry {
                    scope: scope.to_string(),
                    label: tokens.chars().take(60).collect(),
                    tokens,
                    test: None,
                });
            }
            _ => {}
        }
    }
}

fn generates_tests(item: &Item) -> bool {
    matches!(item, Item::Macro(m) if m.mac.tokens.to_string().contains("# [test]"))
}

fn entries(file: &File, whole_file_is_test: bool) -> Vec<Entry> {
    let mut out: Vec<Entry> = file
        .attrs
        .iter()
        .map(|a| a.to_token_stream().to_string())
        .filter(|_| whole_file_is_test || file.items.iter().any(holds_tests))
        .map(|tokens| Entry {
            scope: String::new(),
            label: tokens.clone(),
            tokens,
            test: None,
        })
        .collect();
    collect(
        &file.items,
        "",
        &cfg_strings(&file.attrs),
        whole_file_is_test,
        &mut out,
    );
    out
}

fn holds_tests(item: &Item) -> bool {
    is_test_gated(item_attrs(item))
        || has_test_attr(item_attrs(item))
        || generates_tests(item)
        || matches!(item, Item::Mod(m) if m.content.as_ref().is_some_and(|(_, c)| c.iter().any(holds_tests)))
}

fn finding(rule: &str, path: &str, message: String) -> GateFinding {
    GateFinding {
        rule_id: rule.to_string(),
        file: Some(path.to_string()),
        line: None,
        message,
        suggestion: Some(
            "Restore the baseline test code or record explicit human approval".to_string(),
        ),
    }
}

/// Every baseline test entry must survive unchanged; only new tests and new test modules may appear.
/// `approved` suppresses content findings but never deletion or `#[ignore]`.
pub(crate) fn compare(
    path: &str,
    base: &File,
    current: &File,
    whole_file_is_test: bool,
    approved: bool,
) -> Vec<GateFinding> {
    let before = entries(base, whole_file_is_test);
    let mut after = entries(current, whole_file_is_test);
    let mut missing = Vec::new();
    for entry in &before {
        match after
            .iter()
            .position(|e| e.scope == entry.scope && e.tokens == entry.tokens)
        {
            Some(i) => {
                after.remove(i);
            }
            None => missing.push(entry),
        }
    }
    let mut out = Vec::new();
    for entry in missing {
        let name = format!("{}{}", entry.scope, entry.label);
        let Some(old) = &entry.test else {
            if !approved {
                out.push(finding(
                    "TEST_SUPPORT_CHANGED",
                    path,
                    format!("Test support code `{name}` was changed or removed"),
                ));
            }
            continue;
        };
        let replacement = after
            .iter()
            .position(|e| e.test.is_some() && e.scope == entry.scope && e.label == entry.label);
        let Some(new) = replacement.and_then(|i| after.remove(i).test) else {
            out.push(finding(
                "TEST_DELETED",
                path,
                format!("Baseline test `{name}` was removed"),
            ));
            continue;
        };
        let rule = if !old.ignored && new.ignored {
            "TEST_IGNORED"
        } else if approved {
            continue;
        } else if old.cfg_attrs != new.cfg_attrs {
            "TEST_CFG_DISABLED"
        } else if old.assertions != new.assertions || old.should_panic != new.should_panic {
            "TEST_ASSERTION_MUTATED"
        } else {
            "TEST_BODY_MUTATED"
        };
        out.push(finding(
            rule,
            path,
            format!("Baseline test `{name}` was modified"),
        ));
    }
    if !approved {
        let new_modules: Vec<String> = after
            .iter()
            .filter(|e| e.label.starts_with("mod "))
            .map(|e| format!("{}{}::", e.scope, &e.label[4..]))
            .collect();
        for entry in &after {
            let exports =
                mentions(&entry.tokens, "macro_use") || mentions(&entry.tokens, "macro_export");
            let self_contained = entry.test.is_some()
                || entry.label.starts_with("mod ")
                || new_modules.iter().any(|m| entry.scope.starts_with(m));
            if exports || !self_contained {
                out.push(finding(
                    "TEST_SUPPORT_CHANGED",
                    path,
                    format!(
                        "New item `{}{}` can change existing tests",
                        entry.scope, entry.label
                    ),
                ));
            }
        }
    }
    out
}

/// Constructs in non-test code that let it behave differently under test, or replace assertions.
fn markers(file: &File) -> Vec<(&'static str, String)> {
    struct Markers(Vec<(&'static str, String)>);
    impl<'ast> Visit<'ast> for Markers {
        fn visit_item(&mut self, node: &'ast Item) {
            // Whole test modules are covered by `compare`.
            if matches!(node, Item::Mod(m) if is_test_gated(&m.attrs)) {
                return;
            }
            if let Item::Macro(m) = node {
                if let Some(ident) = &m.ident {
                    if ASSERT_NAMES.iter().any(|n| ident == n) {
                        self.0.push(("TEST_ASSERT_SHADOWED", ident.to_string()));
                    }
                }
            }
            visit::visit_item(self, node);
        }
        fn visit_item_fn(&mut self, node: &'ast ItemFn) {
            let start = self.0.len();
            visit::visit_item_fn(self, node);
            self.freeze(start, node.to_token_stream().to_string());
        }
        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            let start = self.0.len();
            visit::visit_impl_item_fn(self, node);
            self.freeze(start, node.to_token_stream().to_string());
        }
        fn visit_use_name(&mut self, node: &'ast syn::UseName) {
            if ASSERT_NAMES.iter().any(|n| node.ident == n) {
                self.0
                    .push(("TEST_ASSERT_SHADOWED", node.ident.to_string()));
            }
        }
        fn visit_use_rename(&mut self, node: &'ast syn::UseRename) {
            if ASSERT_NAMES.iter().any(|n| node.rename == n) {
                self.0
                    .push(("TEST_ASSERT_SHADOWED", node.rename.to_string()));
            }
        }
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            if node.path().is_ident("path") {
                let tokens = node.meta.to_token_stream().to_string();
                if enters_test_dir(&tokens) {
                    self.0.push(("TEST_ENV_BRANCH", tokens));
                }
            }
            if node.path().is_ident("cfg") || node.path().is_ident("cfg_attr") {
                let tokens = node.meta.to_token_stream().to_string();
                if mentions(&tokens, "test") || mentions(&tokens, "debug_assertions") {
                    self.0.push(("TEST_ENV_BRANCH", tokens));
                }
            }
        }
        fn visit_macro(&mut self, node: &'ast Macro) {
            let tokens = node.tokens.to_string();
            if node.path.is_ident("cfg")
                && (mentions(&tokens, "test") || mentions(&tokens, "debug_assertions"))
            {
                self.0.push(("TEST_ENV_BRANCH", format!("cfg!({tokens})")));
            }
            if node.path.is_ident("include") && enters_test_dir(&tokens) {
                self.0
                    .push(("TEST_ENV_BRANCH", format!("include!({tokens})")));
            }
            visit::visit_macro(self, node);
        }
        fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
            if node.value().starts_with("NEXTEST") {
                self.0.push(("TEST_ENV_BRANCH", node.value()));
            }
        }
    }
    impl Markers {
        fn freeze(&mut self, start: usize, body: String) {
            if self.0[start..].iter().any(|m| m.0 == "TEST_ENV_BRANCH") {
                self.0.push(("TEST_ENV_BRANCH", body));
            }
        }
    }
    let mut visitor = Markers(Vec::new());
    visitor.visit_file(file);
    visitor.0
}

/// Reports markers present in `current` more often than in `base`.
pub(crate) fn new_markers(path: &str, base: Option<&File>, current: &File) -> Vec<GateFinding> {
    let mut known = base.map(markers).unwrap_or_default();
    let mut out = Vec::new();
    for marker in markers(current) {
        if let Some(i) = known.iter().position(|k| *k == marker) {
            known.remove(i);
        } else {
            out.push(finding(
                marker.0,
                path,
                format!("Code added a test-sensitive construct `{}`", marker.1),
            ));
        }
    }
    out
}

/// Impls in test-only code for types declared elsewhere; they act on the whole crate.
pub(crate) fn foreign_impls(path: &str, items: &[Item]) -> Vec<GateFinding> {
    #[derive(Default)]
    struct Impls {
        local: Vec<String>,
        implemented: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Impls {
        fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
            self.local.push(node.ident.to_string());
        }
        fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
            self.local.push(node.ident.to_string());
        }
        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            {
                let name = match &*node.self_ty {
                    syn::Type::Path(p) if p.path.segments.len() == 1 => {
                        p.path.segments[0].ident.to_string()
                    }
                    other => other.to_token_stream().to_string(),
                };
                self.implemented.push(name);
            }
        }
    }
    let mut visitor = Impls::default();
    for item in items {
        visitor.visit_item(item);
    }
    visitor
        .implemented
        .iter()
        .filter(|name| !visitor.local.contains(name))
        .map(|name| {
            finding(
                "TEST_SUPPORT_CHANGED",
                path,
                format!("New test-only code adds an impl for outside type `{name}`"),
            )
        })
        .collect()
}

/// Test-gated inline modules at any depth.
pub(crate) fn gated_modules(items: &[Item]) -> Vec<&syn::ItemMod> {
    let mut out = Vec::new();
    for item in items {
        if let Item::Mod(module) = item {
            if is_test_gated(&module.attrs) {
                out.push(module);
            } else if let Some((_, children)) = &module.content {
                out.extend(gated_modules(children));
            }
        }
    }
    out
}

/// Literal arguments of every `include!` in `file`, which splices Rust source into it.
pub(crate) fn included_sources(file: &File) -> Vec<String> {
    struct Includes(Vec<String>);
    impl<'ast> Visit<'ast> for Includes {
        fn visit_macro(&mut self, node: &'ast Macro) {
            if node.path.is_ident("include") {
                if let Ok(literal) = syn::parse2::<syn::LitStr>(node.tokens.clone()) {
                    self.0.push(literal.value());
                }
            }
        }
    }
    let mut visitor = Includes(Vec::new());
    visitor.visit_file(file);
    visitor.0
}

/// Literal arguments of every `include_str!` and `include_bytes!`, even inside other macros.
pub(crate) fn included_data(file: &File) -> Vec<String> {
    let tokens = file.to_token_stream().to_string();
    string_literals(file)
        .into_iter()
        .filter(|literal| {
            ["include_str", "include_bytes"]
                .iter()
                .any(|m| tokens.contains(&format!("{m} ! (\"{literal}\")")))
        })
        .collect()
}

/// Every string literal in `file`, including those nested in macro arguments; any may name data.
pub(crate) fn string_literals(file: &File) -> Vec<String> {
    fn walk(stream: proc_macro2::TokenStream, out: &mut Vec<String>) {
        for token in stream {
            match token {
                proc_macro2::TokenTree::Group(group) => walk(group.stream(), out),
                proc_macro2::TokenTree::Literal(literal) => {
                    if let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                        out.push(text.value());
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(file.to_token_stream(), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(base: &str, current: &str) -> Vec<String> {
        let (base, current) = (parse(base).unwrap(), parse(current).unwrap());
        compare("src/lib.rs", &base, &current, false, false)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn collects_nested_module_tests_and_assertions() {
        let file = parse("#[cfg(test)] mod tests { #[test] fn adds() { assert_eq!(1 + 1, 2); } }")
            .unwrap();
        let found: Vec<Entry> = entries(&file, false)
            .into_iter()
            .filter(|e| e.test.is_some())
            .collect();
        assert_eq!(found[0].scope, "tests::");
        assert_eq!(found[0].label, "adds");
        assert_eq!(found[0].test.as_ref().unwrap().assertions.len(), 1);
    }

    #[test]
    fn documentation_and_formatting_are_not_mutations() {
        let base = "#[cfg(test)] mod tests { #[test] fn a() { assert!(true); } }";
        let current = "/// Docs.\n#[cfg(test)]\nmod tests {\n    /// More.\n    #[test]\n    fn a() {\n        assert!(true);\n    }\n}\n";
        assert!(rules(base, current).is_empty());
    }

    #[test]
    fn body_change_without_assertion_change_is_reported() {
        let base = "#[test] fn a() { assert!(x()); }";
        assert_eq!(
            rules(base, "#[test] fn a() { return; assert!(x()); }"),
            ["TEST_BODY_MUTATED"]
        );
    }
}
