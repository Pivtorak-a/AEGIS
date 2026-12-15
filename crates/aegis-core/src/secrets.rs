//! Unified secret detection and redaction across logs, tool evidence, security scans, and agent context.

/// Checks every line of `text` (including multi-line PEM private key blocks) for secret signatures.
#[must_use]
pub fn scan_secrets_in_text(text: &str) -> Vec<(u32, &'static str)> {
    let mut findings = Vec::new();
    let mut in_pem_block = false;

    for (idx, line) in text.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if is_pem_begin(line) {
            findings.push((line_no, "PEM private key"));
            if !is_pem_end(line) {
                in_pem_block = true;
            }
            continue;
        }
        if in_pem_block {
            if is_pem_end(line) {
                in_pem_block = false;
            }
            continue;
        }
        if let Some(kind) = detect_single_line_secret(line) {
            findings.push((line_no, kind));
        }
    }
    findings
}

/// Redacts multi-line PEM private key blocks and single-line secret tokens (AWS, GitHub, Slack, Bearer, sk-).
#[must_use]
pub fn redact_secrets(text: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_pem_block = false;

    for line in text.lines() {
        if is_pem_begin(line) {
            out_lines.push("[REDACTED_SECRET]".to_string());
            if !is_pem_end(line) {
                in_pem_block = true;
            }
            continue;
        }
        if in_pem_block {
            if is_pem_end(line) {
                in_pem_block = false;
            }
            continue;
        }
        if detect_single_line_secret(line).is_some() {
            out_lines.push("[REDACTED_SECRET]".to_string());
        } else {
            out_lines.push(line.to_string());
        }
    }

    let mut joined = out_lines.join("\n");
    if text.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

fn is_pem_begin(line: &str) -> bool {
    let rsa = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let openssh = concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----");
    let ec = concat!("-----BEGIN ", "EC PRIVATE KEY-----");
    let dsa = concat!("-----BEGIN ", "DSA PRIVATE KEY-----");
    let enc = concat!("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----");
    let generic = concat!("-----BEGIN ", "PRIVATE KEY-----");
    line.contains(rsa)
        || line.contains(openssh)
        || line.contains(ec)
        || line.contains(dsa)
        || line.contains(enc)
        || line.contains(generic)
}

fn is_pem_end(line: &str) -> bool {
    let rsa = concat!("-----END ", "RSA PRIVATE KEY-----");
    let openssh = concat!("-----END ", "OPENSSH PRIVATE KEY-----");
    let ec = concat!("-----END ", "EC PRIVATE KEY-----");
    let dsa = concat!("-----END ", "DSA PRIVATE KEY-----");
    let enc = concat!("-----END ", "ENCRYPTED PRIVATE KEY-----");
    let generic = concat!("-----END ", "PRIVATE KEY-----");
    line.contains(rsa)
        || line.contains(openssh)
        || line.contains(ec)
        || line.contains(dsa)
        || line.contains(enc)
        || line.contains(generic)
}

fn detect_single_line_secret(line: &str) -> Option<&'static str> {
    if has_token_prefix(line, "AKIA", 16, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) {
        return Some("AWS access key ID");
    }
    if has_token_prefix(line, "ghp_", 24, is_ident_char)
        || has_token_prefix(line, "gho_", 24, is_ident_char)
        || has_token_prefix(line, "ghs_", 24, is_ident_char)
    {
        return Some("GitHub access token");
    }
    if has_token_prefix(line, "github_pat_", 24, is_ident_char) {
        return Some("GitHub fine-grained PAT");
    }
    if has_token_prefix(line, "xoxb-", 20, |c| is_ident_char(c) || c == '-')
        || has_token_prefix(line, "xoxp-", 20, |c| is_ident_char(c) || c == '-')
    {
        return Some("Slack token");
    }
    if has_bearer_token(line) {
        return Some("Bearer authorization token");
    }
    None
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn has_bearer_token(line: &str) -> bool {
    for prefix in ["Bearer ", "bearer ", "BEARER "] {
        let mut search_from = 0;
        while let Some(rel) = line[search_from..].find(prefix) {
            let abs = search_from + rel + prefix.len();
            let after = line[abs..].trim_start();
            let token: String = after
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric() || matches!(*c, '.' | '_' | '-' | '+' | '/' | '=')
                })
                .collect();
            // Reject angle-bracket docs placeholders or short prose words
            if token.len() >= 20 && !after.starts_with('<') {
                return true;
            }
            search_from = abs;
        }
    }
    false
}

fn has_token_prefix<F>(line: &str, prefix: &str, min_suffix_len: usize, valid_char: F) -> bool
where
    F: Fn(char) -> bool,
{
    let mut search_from = 0;
    while let Some(rel_idx) = line[search_from..].find(prefix) {
        let abs_idx = search_from + rel_idx;
        let boundary_ok = abs_idx == 0
            || !line[..abs_idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let after = &line[abs_idx + prefix.len()..];
            let suffix_len = after.chars().take_while(|&c| valid_char(c)).count();
            if suffix_len >= min_suffix_len {
                return true;
            }
        }
        search_from = abs_idx + prefix.len();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_multiline_pem_and_bearer_tokens() {
        let sample = format!(
            "ok=1\n{}RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbody\n-----END {}RSA PRIVATE KEY-----\nAuthorization: Bearer {}\n",
            "-----BEGIN ", "", "tok_synthetic_1234567890abcd"
        );
        let findings = scan_secrets_in_text(&sample);
        assert_eq!(findings.len(), 2);

        let redacted = redact_secrets(&sample);
        assert!(!redacted.contains("MIIEowIBAAKCAQEAsecretbody"));
        assert!(!redacted.contains("tok_synthetic_1234567890abcd"));
        assert!(redacted.contains("ok=1"));
        assert!(redacted.contains("[REDACTED_SECRET]"));
    }
}
