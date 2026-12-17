use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
struct State {
    len: usize,
    link: Option<usize>,
    next: HashMap<char, usize>,
    occ: usize,
    first_end: usize,
}

impl State {
    fn new(len: usize, first_end: usize) -> Self {
        Self {
            len,
            link: None,
            next: HashMap::new(),
            occ: 0,
            first_end,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepeatedCandidate {
    pub substring: String,
    pub occ_estimate: usize,
    pub len_chars: usize,
}

pub struct SuffixAutomaton {
    states: Vec<State>,
    chars: Vec<char>,
}

impl SuffixAutomaton {
    /// Builds the Suffix Automaton in linear O(N) time and propagates endpos occurrence counts.
    pub fn build(text: &str) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let n = chars.len();
        let mut states = Vec::with_capacity(n.saturating_mul(2).max(2));
        states.push(State::new(0, 0));
        let mut last = 0usize;

        for (idx, &ch) in chars.iter().enumerate() {
            let cur = states.len();
            let mut cur_state = State::new(states[last].len + 1, idx);
            cur_state.occ = 1;
            states.push(cur_state);

            let mut p = Some(last);
            while let Some(pi) = p {
                if states[pi].next.contains_key(&ch) {
                    break;
                }
                states[pi].next.insert(ch, cur);
                p = states[pi].link;
            }

            if let Some(pi) = p {
                let q = states[pi].next[&ch];
                if states[pi].len + 1 == states[q].len {
                    states[cur].link = Some(q);
                } else {
                    let clone = states.len();
                    let mut clone_state = State::new(states[pi].len + 1, states[q].first_end);
                    clone_state.link = states[q].link;
                    clone_state.next = states[q].next.clone();
                    clone_state.occ = 0;
                    states.push(clone_state);

                    let mut pp = Some(pi);
                    while let Some(ppi) = pp {
                        if states[ppi].next.get(&ch) == Some(&q) {
                            states[ppi].next.insert(ch, clone);
                            pp = states[ppi].link;
                        } else {
                            break;
                        }
                    }
                    states[q].link = Some(clone);
                    states[cur].link = Some(clone);
                }
            } else {
                states[cur].link = Some(0);
            }

            last = cur;
        }

        let max_len = n;
        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); max_len + 1];
        for (i, st) in states.iter().enumerate() {
            if st.len <= max_len {
                buckets[st.len].push(i);
            }
        }
        for len in (1..=max_len).rev() {
            for &v in &buckets[len] {
                if let Some(link) = states[v].link {
                    let add = states[v].occ;
                    states[link].occ = states[link].occ.saturating_add(add);
                }
            }
        }

        Self { states, chars }
    }

    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    /// Extracts top repeated substrings (len in [min_len, max_len], occ >= 2).
    /// When `allow_nested_rules` is true (rounds >= 1), complete rule tokens `{sigil}[0-9a-f]{2}`
    /// are allowed inside candidates so hierarchical nested `@DICT` rules can form,
    /// while torn markers (`{sigil}u(`, `{sigil}W[`, `{sigil}{sigil}`) are strictly excluded.
    pub fn top_repeated_substrings(
        &self,
        min_len: usize,
        max_len: usize,
        max_candidates: usize,
        sigil: char,
        allow_nested_rules: bool,
    ) -> Vec<RepeatedCandidate> {
        let mut scored: Vec<(usize, usize, usize)> = Vec::new();

        for (i, st) in self.states.iter().enumerate().skip(1) {
            if st.occ < 2 || st.len < min_len {
                continue;
            }
            let use_len = st.len.min(max_len);
            if use_len < min_len {
                continue;
            }
            let savings = (st.occ.saturating_sub(1)).saturating_mul(use_len);
            if savings >= 14 {
                scored.push((savings, i, use_len));
            }
        }

        scored.sort_unstable_by(|a, b| b.0.cmp(&a.0));

        let mut out = Vec::with_capacity(max_candidates.min(scored.len()));
        let mut seen = HashSet::new();

        for (_, idx, use_len) in scored {
            if out.len() >= max_candidates {
                break;
            }
            let st = &self.states[idx];
            let end_incl = st.first_end;
            if end_incl + 1 < use_len {
                continue;
            }
            let start = end_incl + 1 - use_len;
            let slice = &self.chars[start..=end_incl];

            let mut best_seg: &[char] = &[];
            let mut seg_start = 0usize;
            let mut pos = 0usize;
            while pos < slice.len() {
                let c = slice[pos];
                let is_break = if c == '\n' || c == '\r' {
                    true
                } else if c == sigil {
                    // Allow complete 2-hex-digit rule tokens `{sigil}xx` when allow_nested_rules is true
                    if allow_nested_rules
                        && pos + 2 < slice.len()
                        && is_lower_hex(slice[pos + 1])
                        && is_lower_hex(slice[pos + 2])
                    {
                        pos += 3;
                        continue;
                    }
                    true
                } else {
                    false
                };

                if is_break {
                    if pos - seg_start > best_seg.len() {
                        best_seg = &slice[seg_start..pos];
                    }
                    pos += 1;
                    seg_start = pos;
                } else {
                    pos += 1;
                }
            }
            if slice.len() - seg_start > best_seg.len() {
                best_seg = &slice[seg_start..];
            }

            if best_seg.len() < min_len || best_seg.iter().all(|c| c.is_whitespace()) {
                continue;
            }

            let sub: String = best_seg.iter().collect();
            if seen.insert(sub.clone()) {
                out.push(RepeatedCandidate {
                    substring: sub,
                    occ_estimate: st.occ,
                    len_chars: best_seg.len(),
                });
            }
        }

        out
    }
}

#[inline]
fn is_lower_hex(c: char) -> bool {
    matches!(c, '0'..='9' | 'a'..='f')
}
