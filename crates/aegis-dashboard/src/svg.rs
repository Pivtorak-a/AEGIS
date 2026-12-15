//! Deterministic inline SVG generator for workspace crate dependency graphs.

use crate::model::escape_html;
use aegis_codeintel::{EdgeConfidence, ProjectMap};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Renders a deterministic SVG diagram of workspace crates and dependency edges colored by `EdgeConfidence`.
#[must_use]
pub fn render_crate_graph_svg(map: &ProjectMap) -> String {
    if map.crates.is_empty() {
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"640\" height=\"120\" role=\"img\" aria-label=\"Empty dependency graph\">\
                <rect width=\"640\" height=\"120\" fill=\"#0f172a\" rx=\"8\"/>\
                <text x=\"24\" y=\"66\" fill=\"#94a3b8\" font-family=\"monospace\" font-size=\"14\">No workspace crates indexed in PROJECT_MAP.json</text>\
                </svg>"
            .to_string();
    }

    let mut sorted_names: Vec<String> = map.crates.iter().map(|c| c.name.clone()).collect();
    sorted_names.sort();

    let cols = 3usize;
    let node_w = 210usize;
    let node_h = 44usize;
    let x_gap = 60usize;
    let y_gap = 70usize;
    let pad = 40usize;

    let mut positions: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (idx, name) in sorted_names.iter().enumerate() {
        let col = idx % cols;
        let row = idx / cols;
        let x = pad + col * (node_w + x_gap);
        let y = pad + 36 + row * (node_h + y_gap);
        positions.insert(name.as_str(), (x, y));
    }

    let rows = sorted_names.len().div_ceil(cols);
    let width = pad * 2 + cols * node_w + (cols.saturating_sub(1)) * x_gap;
    let height = pad * 2 + 36 + rows * node_h + rows.saturating_sub(1) * y_gap;

    let mut svg = String::new();
    let _ = write!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"100%\" style=\"max-width:{width}px;background:#0f172a;border-radius:8px;\" role=\"img\" aria-label=\"Workspace Crate Dependency Graph\">\
         <defs><marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#64748b\"/></marker></defs>\
         <text x=\"{pad}\" y=\"26\" fill=\"#e2e8f0\" font-family=\"monospace\" font-size=\"13\">Confidence: Confirmed=#16a34a | Partial=#2563eb | Inferred=#d97706 | Unsupported=#6b7280</text>"
    );

    for edge in &map.crate_edges {
        if !edge.is_workspace_member || edge.dep_kind == "dev" {
            continue;
        }
        let (Some(&(x1, y1)), Some(&(x2, y2))) = (
            positions.get(edge.from_crate.as_str()),
            positions.get(edge.to_crate.as_str()),
        ) else {
            continue;
        };
        let cx1 = x1 + node_w / 2;
        let cy1 = y1 + node_h / 2;
        let cx2 = x2 + node_w / 2;
        let cy2 = y2 + node_h / 2;
        let stroke = confidence_color(edge.confidence);
        let _ = write!(
            svg,
            "<line x1=\"{cx1}\" y1=\"{cy1}\" x2=\"{cx2}\" y2=\"{cy2}\" stroke=\"{stroke}\" stroke-width=\"2\" stroke-opacity=\"0.8\" marker-end=\"url(#arrow)\"/>"
        );
    }

    for (name, (x, y)) in &positions {
        let tx = x + 12;
        let ty = y + 27;
        let safe_name = escape_html(name);
        let _ = write!(
            svg,
            "<g><rect x=\"{x}\" y=\"{y}\" width=\"{node_w}\" height=\"{node_h}\" rx=\"6\" fill=\"#1e293b\" stroke=\"#38bdf8\" stroke-width=\"1.5\"/>\
             <text x=\"{tx}\" y=\"{ty}\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"13\">{safe_name}</text></g>"
        );
    }

    svg.push_str("</svg>");
    svg
}

const fn confidence_color(conf: EdgeConfidence) -> &'static str {
    match conf {
        EdgeConfidence::Confirmed => "#16a34a",
        EdgeConfidence::Partial => "#2563eb",
        EdgeConfidence::Inferred => "#d97706",
        EdgeConfidence::Unknown => "#9333ea",
        EdgeConfidence::Unsupported => "#6b7280",
    }
}
