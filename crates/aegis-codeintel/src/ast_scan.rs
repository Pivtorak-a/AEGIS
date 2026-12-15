//! Deterministic `syn` AST scanner extracting Rust items, docs, stubs, and `use` imports.

use crate::{EdgeConfidence, ReferenceEdge, SymbolKind, SymbolRecord, VisibilityKind};
use proc_macro2::Span;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned;
use syn::{
    Attribute, Block, Expr, File, ImplItem, Item, ItemImpl, ItemMod, Macro, Stmt, UseTree,
    Visibility,
};

/// Parsed facts extracted from a single Rust source file.
#[derive(Debug, Clone)]
pub struct ParsedRustFile {
    /// Extracted items.
    pub symbols: Vec<SymbolRecord>,
    /// Syntactic `use` import paths extracted from AST.
    pub imports: Vec<String>,
    /// External `mod <name>;` declarations qualified under the current module path.
    pub module_decls: Vec<String>,
}

/// Parses a Rust source file into normalized symbol records, syntactic `use` imports, and `mod` declarations.
#[must_use]
pub fn scan_rust_source(
    crate_name: &str,
    rel_file: &str,
    source: &str,
    default_module_path: &str,
) -> Option<ParsedRustFile> {
    let ast: File = syn::parse_file(source).ok()?;
    let is_test_file = rel_file.contains("/tests/") || rel_file.starts_with("tests/");

    let mut scanner = AstScanner {
        crate_name: crate_name.to_string(),
        rel_file: rel_file.to_string(),
        mod_stack: default_module_path
            .split("::")
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        in_test_context: is_test_file,
        symbols: Vec::new(),
        imports: BTreeSet::new(),
        module_decls: BTreeSet::new(),
    };
    scanner.visit_items(&ast.items);

    Some(ParsedRustFile {
        symbols: scanner.symbols,
        imports: scanner.imports.into_iter().collect(),
        module_decls: scanner.module_decls.into_iter().collect(),
    })
}

/// Converts AST imports into `ReferenceEdge` entries resolved against known crate symbols/modules.
///
/// Unresolved or crate-prefix-only imports are strictly labeled `EdgeConfidence::Inferred` rather than
/// `Confirmed` or `Partial`.
#[must_use]
pub fn resolve_import_edges(
    crate_name: &str,
    rel_file: &str,
    imports: &[String],
    symbol_index: &BTreeMap<String, (String, String)>,
    crate_roots: &BTreeMap<String, String>,
) -> Vec<ReferenceEdge> {
    let mut edges = Vec::new();
    let crate_ident = crate_name.replace('-', "_");
    for imp in imports {
        let mut normalized = imp.clone();
        if let Some(rest) = imp.strip_prefix("crate::") {
            normalized = format!("{crate_ident}::{rest}");
        }

        if let Some((to_file, to_crate)) = symbol_index.get(&normalized) {
            edges.push(ReferenceEdge {
                from_file: rel_file.to_string(),
                from_crate: crate_name.to_string(),
                from_symbol: None,
                to_symbol: normalized,
                to_file: Some(to_file.clone()),
                to_crate: Some(to_crate.clone()),
                edge_kind: "import".to_string(),
                confidence: EdgeConfidence::Confirmed,
            });
        } else {
            let head = normalized.split("::").next().unwrap_or("");
            let matched_crate = crate_roots
                .iter()
                .find(|(cname, _)| cname.replace('-', "_") == head);
            if let Some((to_crate, root_file)) = matched_crate {
                edges.push(ReferenceEdge {
                    from_file: rel_file.to_string(),
                    from_crate: crate_name.to_string(),
                    from_symbol: None,
                    to_symbol: normalized,
                    to_file: Some(root_file.clone()),
                    to_crate: Some(to_crate.clone()),
                    edge_kind: "import".to_string(),
                    confidence: EdgeConfidence::Inferred,
                });
            } else {
                edges.push(ReferenceEdge {
                    from_file: rel_file.to_string(),
                    from_crate: crate_name.to_string(),
                    from_symbol: None,
                    to_symbol: normalized,
                    to_file: None,
                    to_crate: None,
                    edge_kind: "import".to_string(),
                    confidence: EdgeConfidence::Inferred,
                });
            }
        }
    }
    edges
}

struct AstScanner {
    crate_name: String,
    rel_file: String,
    mod_stack: Vec<String>,
    in_test_context: bool,
    symbols: Vec<SymbolRecord>,
    imports: BTreeSet<String>,
    module_decls: BTreeSet<String>,
}

impl AstScanner {
    fn current_module_path(&self) -> String {
        if self.mod_stack.is_empty() {
            self.crate_name.replace('-', "_")
        } else {
            self.mod_stack.join("::")
        }
    }

    fn visit_items(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Fn(f) => {
                    let is_test = self.in_test_context || has_test_attr(&f.attrs);
                    let sig = f.sig.to_token_stream().to_string();
                    let is_stub = !is_test && block_is_explicit_stub(&f.block);
                    self.push_symbol(
                        &f.sig.ident.to_string(),
                        SymbolKind::Function,
                        map_vis(&f.vis),
                        sig,
                        f.span(),
                        f.sig.ident.span(),
                        &f.attrs,
                        is_test,
                        is_stub,
                    );
                }
                Item::Struct(s) => {
                    let generics = s.generics.to_token_stream().to_string();
                    let sig = format!("struct {}{}", s.ident, generics);
                    self.push_symbol(
                        &s.ident.to_string(),
                        SymbolKind::Struct,
                        map_vis(&s.vis),
                        sig,
                        s.span(),
                        s.ident.span(),
                        &s.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Enum(e) => {
                    let variants: Vec<String> =
                        e.variants.iter().map(|v| v.ident.to_string()).collect();
                    let sig = format!("enum {} {{ {} }}", e.ident, variants.join(", "));
                    self.push_symbol(
                        &e.ident.to_string(),
                        SymbolKind::Enum,
                        map_vis(&e.vis),
                        sig,
                        e.span(),
                        e.ident.span(),
                        &e.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Trait(t) => {
                    let sig = format!("trait {}", t.ident);
                    self.push_symbol(
                        &t.ident.to_string(),
                        SymbolKind::Trait,
                        map_vis(&t.vis),
                        sig,
                        t.span(),
                        t.ident.span(),
                        &t.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Type(ty) => {
                    let sig = ty.to_token_stream().to_string();
                    self.push_symbol(
                        &ty.ident.to_string(),
                        SymbolKind::TypeAlias,
                        map_vis(&ty.vis),
                        sig,
                        ty.span(),
                        ty.ident.span(),
                        &ty.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Const(c) => {
                    let sig = format!("const {}: {}", c.ident, c.ty.to_token_stream());
                    self.push_symbol(
                        &c.ident.to_string(),
                        SymbolKind::Const,
                        map_vis(&c.vis),
                        sig,
                        c.span(),
                        c.ident.span(),
                        &c.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Static(st) => {
                    let sig = format!("static {}: {}", st.ident, st.ty.to_token_stream());
                    self.push_symbol(
                        &st.ident.to_string(),
                        SymbolKind::Static,
                        map_vis(&st.vis),
                        sig,
                        st.span(),
                        st.ident.span(),
                        &st.attrs,
                        self.in_test_context,
                        false,
                    );
                }
                Item::Mod(m) => self.visit_mod(m),
                Item::Impl(imp) => self.visit_impl(imp),
                Item::Use(u) => collect_use_tree(&u.tree, "", &mut self.imports),
                _ => {}
            }
        }
    }

    fn visit_mod(&mut self, m: &ItemMod) {
        let is_cfg_test = m
            .attrs
            .iter()
            .any(|a| a.path().is_ident("cfg") && a.to_token_stream().to_string().contains("test"));
        let sig = format!("mod {}", m.ident);
        self.push_symbol(
            &m.ident.to_string(),
            SymbolKind::Module,
            map_vis(&m.vis),
            sig,
            m.span(),
            m.ident.span(),
            &m.attrs,
            self.in_test_context || is_cfg_test,
            false,
        );

        if m.content.is_none() && !self.in_test_context && !is_cfg_test {
            let parent_mod = self.current_module_path();
            self.module_decls
                .insert(format!("{parent_mod}::{}", m.ident));
        }

        if let Some((_, items)) = &m.content {
            let prev_test = self.in_test_context;
            self.in_test_context = prev_test || is_cfg_test;
            self.mod_stack.push(m.ident.to_string());
            self.visit_items(items);
            self.mod_stack.pop();
            self.in_test_context = prev_test;
        }
    }

    fn visit_impl(&mut self, imp: &ItemImpl) {
        let self_ty = imp.self_ty.to_token_stream().to_string();
        let trait_prefix = imp
            .trait_
            .as_ref()
            .map(|(_, path, _)| format!("{} for ", path.to_token_stream()))
            .unwrap_or_default();

        for item in &imp.items {
            if let ImplItem::Fn(m) = item {
                let is_stub = !self.in_test_context && block_is_explicit_stub(&m.block);
                let name = format!("{self_ty}::{}", m.sig.ident);
                let sig = format!(
                    "impl {trait_prefix}{self_ty} {{ {} }}",
                    m.sig.to_token_stream()
                );
                let vis = if imp.trait_.is_some() {
                    // Trait impl methods inherit visibility from the trait; doc lives on the trait definition.
                    VisibilityKind::Private
                } else {
                    map_vis(&m.vis)
                };
                self.push_symbol(
                    &name,
                    SymbolKind::Method,
                    vis,
                    sig,
                    m.span(),
                    m.sig.ident.span(),
                    &m.attrs,
                    self.in_test_context,
                    is_stub,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_symbol(
        &mut self,
        name: &str,
        kind: SymbolKind,
        visibility: VisibilityKind,
        signature: String,
        span: Span,
        ident_span: Span,
        attrs: &[Attribute],
        is_test: bool,
        is_stub_body: bool,
    ) {
        let module_path = self.current_module_path();
        let qualified_name = format!("{module_path}::{name}");
        let (has_doc, doc_summary, doc_is_placeholder) = extract_doc_info(attrs);
        let start = span.start();
        let end = span.end();
        let id_start = ident_span.start();
        let id_end = ident_span.end();

        self.symbols.push(SymbolRecord {
            crate_name: self.crate_name.clone(),
            module_path,
            name: name.to_string(),
            qualified_name,
            kind,
            visibility,
            signature,
            file: self.rel_file.clone(),
            line_start: u32::try_from(start.line).unwrap_or(1),
            line_end: u32::try_from(end.line).unwrap_or(1),
            col_start: u32::try_from(start.column).unwrap_or(0),
            col_end: u32::try_from(end.column).unwrap_or(0),
            ident_line: u32::try_from(id_start.line).unwrap_or(1),
            ident_col_start: u32::try_from(id_start.column).unwrap_or(0),
            ident_col_end: u32::try_from(id_end.column).unwrap_or(0),
            is_test,
            has_doc,
            doc_summary,
            doc_is_placeholder,
            is_stub_body,
            scip_symbol: None,
        });
    }
}

fn map_vis(vis: &Visibility) -> VisibilityKind {
    match vis {
        Visibility::Public(_) => VisibilityKind::Public,
        Visibility::Restricted(r) => {
            let path_str = r.path.to_token_stream().to_string();
            if path_str == "crate" {
                VisibilityKind::PublicCrate
            } else {
                VisibilityKind::Restricted
            }
        }
        Visibility::Inherited => VisibilityKind::Private,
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

fn extract_doc_info(attrs: &[Attribute]) -> (bool, Option<String>, bool) {
    let mut lines = Vec::new();
    for attr in attrs {
        if attr.path().is_ident("doc") {
            if let syn::Meta::NameValue(nv) = &attr.meta {
                if let Expr::Lit(lit) = &nv.value {
                    if let syn::Lit::Str(s) = &lit.lit {
                        lines.push(s.value().trim().to_string());
                    }
                }
            }
        }
    }
    if lines.is_empty() {
        return (false, None, false);
    }
    let joined = lines.join(" ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return (false, None, true);
    }
    let upper = trimmed.to_ascii_uppercase();
    let is_placeholder = matches!(upper.as_str(), "TODO" | "TBD" | "FIXME" | "STUB")
        || upper.starts_with("TODO:")
        || upper.starts_with("TBD:")
        || upper.starts_with("PLACEHOLDER");
    let first_line = lines
        .into_iter()
        .find(|l| !l.is_empty())
        .map(|s| s.chars().take(120).collect());
    (true, first_line, is_placeholder)
}

fn block_is_explicit_stub(block: &Block) -> bool {
    if block.stmts.is_empty() {
        return false;
    }
    if block.stmts.len() == 1 {
        let mac_opt: Option<&Macro> = match &block.stmts[0] {
            Stmt::Macro(m) => Some(&m.mac),
            Stmt::Expr(Expr::Macro(m), _) => Some(&m.mac),
            _ => None,
        };
        if let Some(mac) = mac_opt {
            if let Some(ident) = mac.path.segments.last().map(|s| s.ident.to_string()) {
                if matches!(ident.as_str(), "todo" | "unimplemented") {
                    return true;
                }
            }
        }
    }
    false
}

fn collect_use_tree(tree: &UseTree, prefix: &str, out: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(p) => {
            let next = if prefix.is_empty() {
                p.ident.to_string()
            } else {
                format!("{prefix}::{}", p.ident)
            };
            collect_use_tree(&p.tree, &next, out);
        }
        UseTree::Name(n) => {
            let full = if prefix.is_empty() {
                n.ident.to_string()
            } else if n.ident == "self" {
                prefix.to_string()
            } else {
                format!("{prefix}::{}", n.ident)
            };
            out.insert(full);
        }
        UseTree::Rename(r) => {
            let full = if prefix.is_empty() {
                r.ident.to_string()
            } else {
                format!("{prefix}::{}", r.ident)
            };
            out.insert(full);
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string());
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_docs_signatures_and_stub_detection() {
        let src = r#"
            /// Adds numbers.
            pub fn good(a: i32) -> i32 { a }

            /// TODO
            pub fn placeholder() -> i32 { todo!() }
        "#;
        let parsed = scan_rust_source("demo", "src/lib.rs", src, "demo").unwrap();
        assert_eq!(parsed.symbols.len(), 2);
        assert!(parsed.symbols[0].has_doc);
        assert!(!parsed.symbols[0].is_stub_body);
        assert!(parsed.symbols[1].doc_is_placeholder);
        assert!(parsed.symbols[1].is_stub_body);
    }
}
