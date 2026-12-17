use std::collections::HashSet;

const NO_EDGE: u32 = u32::MAX;
const NO_LINK: u32 = u32::MAX;

/// Flat Arena transition edge node (linked-list per state inside one contiguous Vec).
/// Eliminates per-state `HashMap<char, usize>` heap allocations for 5x-10x faster SAM builds.
#[derive(Debug, Clone, Copy)]
struct Edge {
    ch: char,
    to: u32,
    next_edge: u32,
}

#[derive(Debug, Clone, Copy)]
struct State {
    len: u32,
    link: u32,
    first_edge: u32,
    occ: u32,
    first_end: u32,
}

impl State {
    #[inline]
    fn new(len: u32, first_end: u32) -> Self {
        Self {
            len,
            link: NO_LINK,
            first_edge: NO_EDGE,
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
    edges: Vec<Edge>,
    chars: Vec<char>,
}

impl SuffixAutomaton {
    #[inline]
    fn get_edge(states: &[State], edges: &[Edge], state_idx: usize, ch: char) -> Option<usize> {
        let mut e = states[state_idx].first_edge;
        while e != NO_EDGE {
            let edge = edges[e as usize];
            if edge.ch == ch {
                return Some(edge.to as usize);
            }
            e = edge.next_edge;
        }
        None
    }

    #[inline]
    fn set_edge(states: &mut [State], edges: &mut Vec<Edge>, state_idx: usize, ch: char, to: usize) {
        let mut e = states[state_idx].first_edge;
        while e != NO_EDGE {
            if edges[e as usize].ch == ch {
                edges[e as usize].to = to as u32;
                return;
            }
            e = edges[e as usize].next_edge;
        }
        let new_idx = edges.len() as u32;
        edges.push(Edge {
            ch,
            to: to as u32,
            next_edge: states[state_idx].first_edge,
        });
        states[state_idx].first_edge = new_idx;
    }

    #[inline]
    fn clone_edges(states: &mut [State], edges: &mut Vec<Edge>, src: usize, dst: usize) {
        let mut e = states[src].first_edge;
        let mut head = NO_EDGE;
        while e != NO_EDGE {
            let edge = edges[e as usize];
            let new_idx = edges.len() as u32;
            edges.push(Edge {
                ch: edge.ch,
                to: edge.to,
                next_edge: head,
            });
            head = new_idx;
            e = edge.next_edge;
        }
        states[dst].first_edge = head;
    }

    /// Builds the Flat Arena Suffix Automaton in linear O(N) time with contiguous memory layout
    /// and counting-sort endpos occurrence propagation (zero per-state HashMaps).
    pub fn build(text: &str) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let n = chars.len();
        let mut states = Vec::with_capacity(n.saturating_mul(2).max(2));
        let mut edges = Vec::with_capacity(n.saturating_mul(3).max(4));
        states.push(State::new(0, 0));
        let mut last = 0usize;

        for (idx, &ch) in chars.iter().enumerate() {
            let cur = states.len();
            let mut cur_state = State::new(states[last].len + 1, idx as u32);
            cur_state.occ = 1;
            states.push(cur_state);

            let mut p = last as u32;
            while p != NO_LINK {
                if Self::get_edge(&states, &edges, p as usize, ch).is_some() {
                    break;
                }
                Self::set_edge(&mut states, &mut edges, p as usize, ch, cur);
                p = states[p as usize].link;
            }

            if p != NO_LINK {
                let pi = p as usize;
                let q = Self::get_edge(&states, &edges, pi, ch).unwrap();
                if states[pi].len + 1 == states[q].len {
                    states[cur].link = q as u32;
                } else {
                    let clone = states.len();
                    let mut clone_state = State::new(states[pi].len + 1, states[q].first_end);
                    clone_state.link = states[q].link;
                    clone_state.occ = 0;
                    states.push(clone_state);
                    Self::clone_edges(&mut states, &mut edges, q, clone);

                    let mut pp = p;
                    while pp != NO_LINK {
                        let ppi = pp as usize;
                        if Self::get_edge(&states, &edges, ppi, ch) == Some(q) {
                            Self::set_edge(&mut states, &mut edges, ppi, ch, clone);
                            pp = states[ppi].link;
                        } else {
                            break;
                        }
                    }
                    states[q].link = clone as u32;
                    states[cur].link = clone as u32;
                }
            } else {
                states[cur].link = 0;
            }

            last = cur;
        }

        // Flat counting sort by state.len (zero Vec<Vec<usize>> allocations)
        let num_states = states.len();
        let mut count = vec![0usize; n + 1];
        for st in &states {
            let l = (st.len as usize).min(n);
            count[l] += 1;
        }
        for i in 1..=n {
            count[i] += count[i - 1];
        }
        let mut order = vec![0u32; num_states];
        for (i, st) in states.iter().enumerate() {
            let l = (st.len as usize).min(n);
            count[l] -= 1;
            order[count[l]] = i as u32;
        }
        for &v in order.iter().rev() {
            let vi = v as usize;
            let link = states[vi].link;
            if link != NO_LINK {
                let add = states[vi].occ;
                states[link as usize].occ = states[link as usize].occ.saturating_add(add);
            }
        }

        Self {
            states,
            edges,
            chars,
        }
    }

    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Extracts top repeated substrings (len in [min_len, max_len], occ >= 2).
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
            let occ = st.occ as usize;
            let st_len = st.len as usize;
            if occ < 2 || st_len < min_len {
                continue;
            }
            let use_len = st_len.min(max_len);
            if use_len < min_len {
                continue;
            }
            let savings = (occ.saturating_sub(1)).saturating_mul(use_len);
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
            let end_incl = st.first_end as usize;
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
                    occ_estimate: st.occ as usize,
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
