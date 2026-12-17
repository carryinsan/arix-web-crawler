use std::time::Instant;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::compress::bpe::BpeCounter;
use crate::compress::sam::SuffixAutomaton;

const SIGIL_CANDIDATES: [char; 5] = ['§', '¤', '◊', '∆', '¶'];

static SELF_LINK_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\[(https?://[^\]\s\r\n]+)\]\((https?://[^\)\s\r\n]+)\)").unwrap());

#[inline]
fn is_lower_hex_char(c: char) -> bool {
    matches!(c, '0'..='9' | 'a'..='f')
}

/// Escapes dictionary values unambiguously using `sigil`, while preserving nested
/// prefix-free rule tokens `{sigil}[0-9a-f]{2}` verbatim so hierarchical rules decode cleanly.
fn escape_dict_val(val: &str, sigil: char) -> String {
    let chars: Vec<char> = val.chars().collect();
    let mut out = String::with_capacity(val.len() + 8);
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '|' || ch == '}' || ch == '\n' || ch == '\r' {
            out.push(sigil);
            match ch {
                '|' => out.push('p'),
                '}' => out.push('c'),
                '\n' => out.push('n'),
                '\r' => out.push('r'),
                _ => unreachable!(),
            }
            i += 1;
        } else if ch == sigil {
            // Preserve nested rule token `{sigil}xx` verbatim
            if i + 2 < chars.len()
                && is_lower_hex_char(chars[i + 1])
                && is_lower_hex_char(chars[i + 2])
            {
                out.push(sigil);
                out.push(chars[i + 1]);
                out.push(chars[i + 2]);
                i += 3;
            } else {
                out.push(sigil);
                out.push('s');
                i += 1;
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

fn unescape_dict_val(val: &str, sigil: char) -> Result<String, String> {
    let mut out = String::with_capacity(val.len());
    let mut chars = val.chars();
    while let Some(ch) = chars.next() {
        if ch == sigil {
            let next = chars
                .next()
                .ok_or_else(|| "TRUNCATED_DICT_ESCAPE".to_string())?;
            match next {
                'p' => out.push('|'),
                'c' => out.push('}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                's' => out.push(sigil),
                other => {
                    // Nested rule token `{sigil}xx`
                    out.push(sigil);
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Stage 1: Collision-Free Sigil Guard & Lossless Canonical Folding.
pub fn stage1_sigil_and_canonical_fold(raw: &str) -> (char, bool, String) {
    let mut chosen = None;
    for &cand in &SIGIL_CANDIDATES {
        if !raw.contains(cand) {
            chosen = Some(cand);
            break;
        }
    }

    let (sigil, escaped_sigil, mut text) = match chosen {
        Some(s) => (s, false, raw.to_string()),
        None => {
            let s = SIGIL_CANDIDATES[0];
            let mut doubled = String::with_capacity(raw.len() + 32);
            for ch in raw.chars() {
                if ch == s {
                    doubled.push(s);
                    doubled.push(s);
                } else {
                    doubled.push(ch);
                }
            }
            (s, true, doubled)
        }
    };

    if text.contains("](") {
        let folded_links = SELF_LINK_RE.replace_all(&text, |caps: &regex::Captures| {
            let a = &caps[1];
            let b = &caps[2];
            if a == b && !a.contains(sigil) {
                format!("{sigil}u({a})")
            } else {
                caps[0].to_string()
            }
        });
        text = folded_links.into_owned();
    }

    text = fold_markdown_table_padding(&text, sigil);
    (sigil, escaped_sigil, text)
}

fn fold_markdown_table_padding(text: &str, sigil: char) -> String {
    if !text.contains('|') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let line_start = idx;
        while idx < bytes.len() && bytes[idx] != b'\n' {
            idx += 1;
        }
        let line_end = idx;
        let has_nl = idx < bytes.len() && bytes[idx] == b'\n';
        if has_nl {
            idx += 1;
        }
        let line = &text[line_start..line_end];

        if line.starts_with('|')
            && line.ends_with('|')
            && line.len() >= 12
            && !line.contains(sigil)
            && !line.contains('\r')
        {
            let inner = &line[1..line.len() - 1];
            let cells: Vec<&str> = inner.split('|').collect();
            if cells.len() >= 2 {
                let mut widths: Vec<String> = Vec::with_capacity(cells.len());
                let mut compact_cells: Vec<&str> = Vec::with_capacity(cells.len());
                let mut total_saved_spaces = 0usize;

                for cell in &cells {
                    let left_spaces = cell.bytes().take_while(|&b| b == b' ').count();
                    let trimmed_left = &cell[left_spaces..];
                    let right_spaces = trimmed_left.bytes().rev().take_while(|&b| b == b' ').count();
                    let core = &trimmed_left[..trimmed_left.len() - right_spaces];
                    if left_spaces + right_spaces >= 3 {
                        total_saved_spaces += left_spaces + right_spaces;
                    }
                    widths.push(format!("{left_spaces},{right_spaces}"));
                    compact_cells.push(core);
                }

                let header = format!("{sigil}W[{}]", widths.join(";"));
                let folded_line = format!("{header}|{}|", compact_cells.join("|"));
                if total_saved_spaces >= 6 && folded_line.len() + 2 < line.len() {
                    out.push_str(&folded_line);
                    if has_nl {
                        out.push('\n');
                    }
                    continue;
                }
            }
        }

        out.push_str(line);
        if has_nl {
            out.push('\n');
        }
    }

    out
}

fn unfold_markdown_table_padding(
    text: &str,
    sigil: char,
    escaped_sigil: bool,
) -> Result<String, String> {
    let marker = format!("{sigil}W[");
    let doubled = format!("{sigil}{sigil}");
    if !text.contains(&marker) {
        return Ok(text.to_string());
    }
    let mut out = String::with_capacity(text.len() + 64);
    let mut idx = 0usize;
    let bytes = text.as_bytes();

    while idx < bytes.len() {
        let line_start = idx;
        while idx < bytes.len() && bytes[idx] != b'\n' {
            idx += 1;
        }
        let line_end = idx;
        let has_nl = idx < bytes.len() && bytes[idx] == b'\n';
        if has_nl {
            idx += 1;
        }
        let line = &text[line_start..line_end];

        // If escaped_sigil is true, a line starting with `§§W[` is an escaped literal, NOT a table header!
        let is_escaped_literal = escaped_sigil && line.starts_with(&doubled);
        if !is_escaped_literal {
            if let Some(rest) = line.strip_prefix(&marker) {
                let close_bracket = rest
                    .find("]|")
                    .ok_or_else(|| "MALFORMED_TABLE_WIDTH_HEADER".to_string())?;
                let spec = &rest[..close_bracket];
                let table_part = &rest[close_bracket + 1..];
                if !table_part.starts_with('|') || !table_part.ends_with('|') {
                    return Err("MALFORMED_TABLE_ROW".to_string());
                }
                let inner = &table_part[1..table_part.len() - 1];
                let cells: Vec<&str> = inner.split('|').collect();
                let specs: Vec<&str> = spec.split(';').collect();
                if cells.len() != specs.len() {
                    return Err("TABLE_WIDTH_COUNT_MISMATCH".to_string());
                }
                out.push('|');
                for (cell, sp) in cells.iter().zip(specs.iter()) {
                    let mut parts = sp.split(',');
                    let l: usize = parts
                        .next()
                        .and_then(|x| x.parse().ok())
                        .ok_or_else(|| "BAD_LEFT_PAD".to_string())?;
                    let r: usize = parts
                        .next()
                        .and_then(|x| x.parse().ok())
                        .ok_or_else(|| "BAD_RIGHT_PAD".to_string())?;
                    for _ in 0..l {
                        out.push(' ');
                    }
                    out.push_str(cell);
                    for _ in 0..r {
                        out.push(' ');
                    }
                    out.push('|');
                }
                if has_nl {
                    out.push('\n');
                }
                continue;
            }
        }

        out.push_str(line);
        if has_nl {
            out.push('\n');
        }
    }

    Ok(out)
}

/// Sigil-aware self-link unfolder that skips `§§` intact when `escaped_sigil == true`.
fn unfold_self_links(text: &str, sigil: char, escaped_sigil: bool) -> Result<String, String> {
    let prefix = format!("{sigil}u(");
    if !text.contains(&prefix) {
        return Ok(text.to_string());
    }
    let slen = sigil.len_utf8();
    let mut out = String::with_capacity(text.len() + 64);
    let mut pos = 0usize;

    while pos < text.len() {
        let rest = &text[pos..];
        if escaped_sigil && rest.starts_with(sigil) && rest[slen..].starts_with(sigil) {
            // Skip paired `§§` intact!
            out.push(sigil);
            out.push(sigil);
            pos += slen * 2;
            continue;
        }
        if rest.starts_with(&prefix) {
            let after = &rest[prefix.len()..];
            let close = after
                .find(')')
                .ok_or_else(|| "UNTERMINATED_SELF_LINK".to_string())?;
            let url = &after[..close];
            out.push('[');
            out.push_str(url);
            out.push_str("](");
            out.push_str(url);
            out.push(')');
            pos += prefix.len() + close + 1;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    Ok(out)
}

/// Sigil-aware substring replacement for dict encoding & decoding:
/// skips paired `§§` intact when `escaped_sigil == true` so `§§00` is NEVER
/// mistaken for rule `§00`.
fn replace_sigil_safe(
    text: &str,
    from: &str,
    to: &str,
    sigil: char,
    escaped_sigil: bool,
) -> String {
    if !text.contains(from) {
        return text.to_string();
    }
    if !escaped_sigil {
        return text.replace(from, to);
    }
    let slen = sigil.len_utf8();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    while pos < text.len() {
        let rest = &text[pos..];
        if escaped_sigil && rest.starts_with(sigil) && rest[slen..].starts_with(sigil) {
            out.push(sigil);
            out.push(sigil);
            pos += slen * 2;
            continue;
        }
        if rest.starts_with(from) {
            out.push_str(to);
            pos += from.len();
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

/// Stage 2 & 3a: BPE-Objective Re-Pair Grammar Inference over Linear-Time Suffix Automaton.
/// Uses prefix-free fixed-width 2-hex-digit rule tokens `{sigil}{id:02x}` (e.g. `§00`, `§01`)
/// so `§01` can never prefix-collide with `§10`.
pub fn stage2_repair_bpe_optimal(
    input: &str,
    bpe: &BpeCounter,
    sigil: char,
    escaped_sigil: bool,
    soft_cap_ms: u64,
    started: Instant,
) -> (Vec<(String, String)>, String) {
    let mut current = input.to_string();
    let mut dict: Vec<(String, String)> = Vec::new();
    let max_rules = 64usize;

    for round in 0..3 {
        if started.elapsed().as_millis() as u64 >= soft_cap_ms || dict.len() >= max_rules {
            break;
        }
        if current.len() < 80 {
            break;
        }

        let sam = SuffixAutomaton::build(&current);
        let candidates = sam.top_repeated_substrings(10, 240, 128, sigil, round >= 1);
        if candidates.is_empty() {
            break;
        }

        let mut hoisted_this_round = 0usize;
        let hoist_cap_ms = soft_cap_ms.saturating_add(6);
        for cand in candidates {
            if (hoisted_this_round > 0 && started.elapsed().as_millis() as u64 >= soft_cap_ms)
                || started.elapsed().as_millis() as u64 >= hoist_cap_ms
                || dict.len() >= max_rules
            {
                break;
            }
            if cand.substring.contains('\n') || cand.substring.contains('\r') {
                continue;
            }
            let freq = current.matches(&cand.substring).count();
            if freq < 2 {
                continue;
            }

            // Fixed-width 2-hex-digit rule token (prefix-free!)
            let rule_id = format!("{sigil}{:02x}", dict.len());
            let tau_p = bpe.count_exact(&cand.substring);
            let tau_sym = bpe.count_exact(&rule_id);
            let tau_def = bpe.count_exact(&format!("{rule_id}:="));

            let gain_per_occ = tau_p as isize - tau_sym as isize;
            let delta_tokens =
                (freq as isize) * gain_per_occ - (tau_p as isize + tau_def as isize + 2);

            if delta_tokens > 0 {
                let replaced =
                    replace_sigil_safe(&current, &cand.substring, &rule_id, sigil, escaped_sigil);
                if replaced.len() < current.len() {
                    dict.push((rule_id, cand.substring));
                    current = replaced;
                    hoisted_this_round += 1;
                }
            }
        }

        if hoisted_this_round == 0 || round == 2 {
            break;
        }
    }

    (dict, current)
}

/// Stage 3b: Typed Columnar Tuple Folding for repeated homogeneous JSON object arrays.
pub fn stage3_fold_columnar_tuples(input: &str, sigil: char) -> (String, usize) {
    let mut current = input.to_string();
    let mut tuple_count = 0usize;

    if current.contains("[{\"") {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(start) = rest.find("[{\"") {
            out.push_str(&rest[..start]);
            let candidate_slice = &rest[start..];
            if let Some((consumed_len, folded)) = try_fold_json_array_at(candidate_slice, sigil, false) {
                out.push_str(&folded);
                rest = &candidate_slice[consumed_len..];
                tuple_count += 1;
            } else {
                out.push_str("[{\"");
                rest = &candidate_slice[3..];
            }
        }
        out.push_str(rest);
        current = out;
    }

    if current.contains("[\n  {\n") {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(start) = rest.find("[\n  {\n") {
            out.push_str(&rest[..start]);
            let candidate_slice = &rest[start..];
            if let Some((consumed_len, folded)) = try_fold_json_array_at(candidate_slice, sigil, true) {
                out.push_str(&folded);
                rest = &candidate_slice[consumed_len..];
                tuple_count += 1;
            } else {
                out.push_str("[\n  {\n");
                rest = &candidate_slice[6..];
            }
        }
        out.push_str(rest);
        current = out;
    }

    (current, tuple_count)
}

fn try_fold_json_array_at(s: &str, sigil: char, pretty: bool) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut end_idx = None;

    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    end_idx = Some(i + 1);
                    break;
                }
            }
            _ => {}
        }
    }

    let end = end_idx?;
    let raw_arr = &s[..end];
    if raw_arr.contains(sigil) || raw_arr.contains('\r') {
        return None;
    }
    if !pretty && raw_arr.contains('\n') {
        return None;
    }

    let parsed: serde_json::Value = serde_json::from_str(raw_arr).ok()?;
    let arr = parsed.as_array()?;
    if arr.len() < 3 {
        return None;
    }

    let canonical_check = if pretty {
        serde_json::to_string_pretty(&parsed).ok()
    } else {
        serde_json::to_string(&parsed).ok()
    };
    if canonical_check.as_deref() != Some(raw_arr) {
        return None;
    }

    let first_obj = arr[0].as_object()?;
    if first_obj.len() < 2 {
        return None;
    }
    let keys: Vec<String> = first_obj.keys().cloned().collect();
    if keys
        .iter()
        .any(|k| k.contains(',') || k.contains(')') || k.contains(sigil))
    {
        return None;
    }

    let mut rows: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object()?;
        if obj.len() != keys.len() {
            return None;
        }
        let mut row_vals: Vec<String> = Vec::with_capacity(keys.len());
        for (idx, (k, v)) in obj.iter().enumerate() {
            if k != &keys[idx] {
                return None;
            }
            let v_str = serde_json::to_string(v).ok()?;
            if v_str.contains('|')
                || v_str.contains(';')
                || v_str.contains(']')
                || v_str.contains(sigil)
            {
                return None;
            }
            row_vals.push(v_str);
        }
        rows.push(row_vals.join("|"));
    }

    let tag = if pretty { "PTUPLE" } else { "TUPLE" };
    let folded = format!("{sigil}{tag}({})[{}]", keys.join(","), rows.join(";"));
    if folded.len() + 8 < raw_arr.len() {
        Some((end, folded))
    } else {
        None
    }
}

/// Sigil-aware columnar tuple unfolder skipping `§§` intact when `escaped_sigil == true`.
fn unfold_columnar_tuples(
    text: &str,
    sigil: char,
    escaped_sigil: bool,
) -> Result<String, String> {
    let prefix_c = format!("{sigil}TUPLE(");
    let prefix_p = format!("{sigil}PTUPLE(");
    if !text.contains(&prefix_c) && !text.contains(&prefix_p) {
        return Ok(text.to_string());
    }
    let slen = sigil.len_utf8();
    let mut out = String::with_capacity(text.len() + 128);
    let mut pos = 0usize;

    while pos < text.len() {
        let rest = &text[pos..];
        if escaped_sigil && rest.starts_with(sigil) && rest[slen..].starts_with(sigil) {
            out.push(sigil);
            out.push(sigil);
            pos += slen * 2;
            continue;
        }
        let matched = if rest.starts_with(&prefix_c) {
            Some((prefix_c.len(), false))
        } else if rest.starts_with(&prefix_p) {
            Some((prefix_p.len(), true))
        } else {
            None
        };
        if let Some((plen, is_pretty)) = matched {
            let after = &rest[plen..];
            let close_keys = after
                .find(")[")
                .ok_or_else(|| "MALFORMED_TUPLE_KEYS".to_string())?;
            let keys: Vec<&str> = after[..close_keys].split(',').collect();
            let after_vals = &after[close_keys + 2..];
            let close_vals = after_vals
                .find(']')
                .ok_or_else(|| "UNTERMINATED_TUPLE_BODY".to_string())?;
            let body = &after_vals[..close_vals];

            let mut rebuilt = String::new();
            rebuilt.push('[');
            for (r_idx, row) in body.split(';').enumerate() {
                if r_idx > 0 {
                    rebuilt.push(',');
                }
                let vals: Vec<&str> = row.split('|').collect();
                if vals.len() != keys.len() {
                    return Err("TUPLE_ARITY_MISMATCH".to_string());
                }
                rebuilt.push('{');
                for (k_idx, (&k, &v)) in keys.iter().zip(vals.iter()).enumerate() {
                    if k_idx > 0 {
                        rebuilt.push(',');
                    }
                    let k_json = serde_json::to_string(k).map_err(|e| e.to_string())?;
                    rebuilt.push_str(&k_json);
                    rebuilt.push(':');
                    rebuilt.push_str(v);
                }
                rebuilt.push('}');
            }
            rebuilt.push(']');
            if is_pretty {
                let val: serde_json::Value =
                    serde_json::from_str(&rebuilt).map_err(|_| "PTUPLE_REPARSE".to_string())?;
                let pretty_s = serde_json::to_string_pretty(&val)
                    .map_err(|_| "PTUPLE_FORMAT".to_string())?;
                out.push_str(&pretty_s);
            } else {
                out.push_str(&rebuilt);
            }
            pos += plen + close_keys + 2 + close_vals + 1;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    Ok(out)
}

pub fn format_with_dict_header(
    sigil: char,
    escaped_sigil: bool,
    dict: &[(String, String)],
    packed_body: &str,
) -> String {
    let esc_flag = if escaped_sigil { "1" } else { "0" };
    if dict.is_empty() {
        format!("@ARIX4[{sigil},{esc_flag}]\n{packed_body}")
    } else {
        let mut entries = Vec::with_capacity(dict.len());
        for (sym, val) in dict {
            entries.push(format!("{sym}:={}", escape_dict_val(val, sigil)));
        }
        format!(
            "@ARIX4[{sigil},{esc_flag}]@DICT{{{}}}\n{packed_body}",
            entries.join("|")
        )
    }
}

/// Deterministic Inverse Decoder: `Decode(Encode(D)) === D` bit-for-bit.
pub fn decode_deterministic(payload: &str) -> Result<String, String> {
    // Handle Tier 1 batch container: @ARIX4[B]\n followed by length-prefixed chunks
    if let Some(mut rest) = payload.strip_prefix("@ARIX4[B]\n") {
        const BOUNDARY: &str = "\n\n===ARIX_DOC_BOUNDARY===\n\n";
        let mut docs = Vec::new();
        while !rest.is_empty() {
            let colon = rest
                .find(':')
                .ok_or_else(|| "MALFORMED_BATCH_LEN".to_string())?;
            let len: usize = rest[..colon]
                .parse()
                .map_err(|_| "INVALID_BATCH_LEN".to_string())?;
            let after_colon = &rest[colon + 1..];
            if after_colon.len() < len || !after_colon.is_char_boundary(len) {
                return Err("TRUNCATED_BATCH_CHUNK".to_string());
            }
            let chunk = &after_colon[..len];
            docs.push(decode_deterministic(chunk)?);
            let after_chunk = &after_colon[len..];
            rest = after_chunk.strip_prefix('\n').unwrap_or(after_chunk);
        }
        return Ok(docs.join(BOUNDARY));
    }

    // Handle Tier 3 raw-escaped payloads that literally started with "@ARIX4["
    if let Some(raw_body) = payload.strip_prefix("@ARIX4[R]\n") {
        return Ok(raw_body.to_string());
    }

    let Some(rest) = payload.strip_prefix("@ARIX4[") else {
        return Ok(payload.to_string());
    };

    let mut chars = rest.chars();
    let sigil = chars
        .next()
        .ok_or_else(|| "MISSING_HEADER_SIGIL".to_string())?;
    if chars.next() != Some(',') {
        return Err("MALFORMED_HEADER_COMMA".to_string());
    }
    let esc_char = chars
        .next()
        .ok_or_else(|| "MISSING_HEADER_ESC_FLAG".to_string())?;
    let escaped_sigil = match esc_char {
        '1' => true,
        '0' => false,
        _ => return Err("INVALID_HEADER_ESC_FLAG".to_string()),
    };
    if chars.next() != Some(']') {
        return Err("MALFORMED_HEADER_CLOSE".to_string());
    }

    let after_header = chars.as_str();
    let (dict, body) = if let Some(after_dict_prefix) = after_header.strip_prefix("@DICT{") {
        let nl_pos = after_dict_prefix
            .find("}\n")
            .ok_or_else(|| "UNTERMINATED_DICT_BLOCK".to_string())?;
        let dict_raw = &after_dict_prefix[..nl_pos];
        let body = &after_dict_prefix[nl_pos + 2..];
        let mut entries = Vec::new();
        if !dict_raw.is_empty() {
            for item in dict_raw.split('|') {
                let eq = item
                    .find(":=")
                    .ok_or_else(|| "MALFORMED_DICT_ENTRY".to_string())?;
                let sym = item[..eq].to_string();
                let val = unescape_dict_val(&item[eq + 2..], sigil)?;
                entries.push((sym, val));
            }
        }
        (entries, body)
    } else if let Some(body) = after_header.strip_prefix('\n') {
        (Vec::new(), body)
    } else {
        return Err("MISSING_HEADER_NEWLINE".to_string());
    };

    // Reverse Stage 3b: Unfold columnar tuples (sigil-aware)
    let mut text = unfold_columnar_tuples(body, sigil, escaped_sigil)?;

    // Reverse Stage 2/3a: Expand @DICT rules in reverse order (sigil-aware, prefix-free)
    for (sym, val) in dict.iter().rev() {
        text = replace_sigil_safe(&text, sym, val, sigil, escaped_sigil);
    }

    // Reverse Stage 1b: Unfold Markdown table padding headers
    text = unfold_markdown_table_padding(&text, sigil, escaped_sigil)?;

    // Reverse Stage 1a: Unfold self-referential Markdown links (sigil-aware)
    text = unfold_self_links(&text, sigil, escaped_sigil)?;

    // Reverse Stage 1 sigil doubling if active
    if escaped_sigil {
        let mut unescaped = String::with_capacity(text.len());
        let mut it = text.chars();
        while let Some(c) = it.next() {
            if c == sigil {
                let next = it
                    .next()
                    .ok_or_else(|| "DANGLING_ESCAPED_SIGIL".to_string())?;
                if next != sigil {
                    return Err("INVALID_ESCAPED_SIGIL_PAIR".to_string());
                }
                unescaped.push(sigil);
            } else {
                unescaped.push(c);
            }
        }
        text = unescaped;
    }

    Ok(text)
}
