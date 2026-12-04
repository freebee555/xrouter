use std::collections::HashSet;

pub const SRS_PREFIX_LABEL: u8 = b'\r';
pub const SRS_ROOT_LABEL: u8 = b'\n';

#[derive(Debug, Clone, Default)]
pub struct SrsDomainMatcher {
    pub leaves: Vec<u64>,
    pub label_bitmap: Vec<u64>,
    pub labels: Vec<u8>,
    pub node_starts: Vec<u32>,
    pub has_wildcard: bool,
}

pub fn build_srs_node_starts(label_bitmap: &[u64], labels_len: usize) -> Vec<u32> {
    if label_bitmap.is_empty() {
        return Vec::new();
    }
    let total_bits = label_bitmap.len() * 64;
    let mut starts = Vec::with_capacity(64);
    starts.push(0);
    let mut zeros_seen = 0usize;
    for bit in 0..total_bits {
        let is_one = (label_bitmap[bit >> 6] & (1u64 << (bit & 63))) != 0;
        if is_one {
            starts.push((bit + 1) as u32);
            if zeros_seen >= labels_len && starts.len() > labels_len + 1 {
                break;
            }
        } else {
            zeros_seen += 1;
        }
    }
    starts
}

impl SrsDomainMatcher {
    pub fn from_raw(leaves: Vec<u64>, label_bitmap: Vec<u64>, labels: Vec<u8>) -> Self {
        let node_starts = build_srs_node_starts(&label_bitmap, labels.len());
        let has_wildcard = labels.contains(&b'*');
        Self {
            leaves,
            label_bitmap,
            labels,
            node_starts,
            has_wildcard,
        }
    }

    pub fn has_entries(&self) -> bool {
        !self.labels.is_empty() || self.is_leaf(0)
    }

    pub fn len(&self) -> usize {
        self.leaves.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_leaf(&self, node: usize) -> bool {
        let word = node >> 6;
        if word >= self.leaves.len() {
            return false;
        }
        (self.leaves[word] & (1u64 << (node & 63))) != 0
    }

    fn node_edges(&self, node: usize) -> (usize, usize) {
        if node + 1 >= self.node_starts.len() {
            return (0, 0);
        }
        let start_bit = self.node_starts[node] as usize;
        let end_bit_raw = self.node_starts[node + 1] as usize;
        if end_bit_raw == 0 || end_bit_raw - 1 < start_bit || start_bit < node {
            return (0, 0);
        }
        let end_bit = end_bit_raw - 1;
        let label_start = start_bit - node;
        let label_end = label_start + (end_bit - start_bit);
        if label_end > self.labels.len() {
            return (0, 0);
        }
        (label_start, label_end)
    }

    fn find_child(&self, node: usize, ch: u8) -> Option<usize> {
        let (lo, hi) = self.node_edges(node);
        if lo >= hi {
            return None;
        }
        self.labels[lo..hi]
            .binary_search(&ch)
            .ok()
            .map(|idx| lo + idx + 1)
    }

    pub fn match_domain(&self, domain: &str) -> bool {
        if self.labels.is_empty() && !self.is_leaf(0) {
            return false;
        }
        let clean = domain.trim().to_ascii_lowercase();
        let clean = clean.strip_suffix('.').unwrap_or(&clean);
        if clean.is_empty() {
            return false;
        }
        let rev: Vec<u8> = clean.bytes().rev().collect();
        if self.has_wildcard {
            return self.match_wildcard(&rev);
        }
        let mut node = 0usize;
        for i in 0..rev.len() {
            if self.find_child(node, SRS_PREFIX_LABEL).is_some() {
                return true;
            }
            if i > 0 && rev[i - 1] == b'.' && self.find_child(node, SRS_ROOT_LABEL).is_some() {
                return true;
            }
            if rev[i] == b'.' && self.find_child(node, SRS_ROOT_LABEL).is_some() {
                return true;
            }
            let Some(next) = self.find_child(node, rev[i]) else {
                return false;
            };
            node = next;
        }
        self.is_leaf(node) || self.find_child(node, SRS_ROOT_LABEL).is_some()
    }

    fn match_wildcard(&self, rev: &[u8]) -> bool {
        let mut steps = 0usize;
        let mut visited: Option<HashSet<(usize, usize)>> = None;
        self.dfs_wildcard(rev, 0, 0, &mut steps, &mut visited)
    }

    fn dfs_wildcard(
        &self,
        rev: &[u8],
        node: usize,
        idx: usize,
        steps: &mut usize,
        visited: &mut Option<HashSet<(usize, usize)>>,
    ) -> bool {
        *steps += 1;
        if *steps > 64 {
            let set = visited.get_or_insert_with(|| HashSet::with_capacity(64));
            if !set.insert((node, idx)) {
                return false;
            }
        }

        if idx == rev.len() {
            if self.is_leaf(node) {
                return true;
            }
            if self.find_child(node, SRS_ROOT_LABEL).is_some()
                || self.find_child(node, SRS_PREFIX_LABEL).is_some()
            {
                return true;
            }
            if let Some(star_node) = self.find_child(node, b'*') {
                if self.dfs_wildcard(rev, star_node, idx, steps, visited) {
                    return true;
                }
            }
            return false;
        }

        if self.find_child(node, SRS_PREFIX_LABEL).is_some() {
            return true;
        }
        if idx > 0 && rev[idx - 1] == b'.' && self.find_child(node, SRS_ROOT_LABEL).is_some() {
            return true;
        }
        if rev[idx] == b'.' && self.find_child(node, SRS_ROOT_LABEL).is_some() {
            return true;
        }
        if let Some(next) = self.find_child(node, rev[idx]) {
            if self.dfs_wildcard(rev, next, idx + 1, steps, visited) {
                return true;
            }
        }
        if let Some(star_node) = self.find_child(node, b'*') {
            for next_idx in idx..=rev.len() {
                if self.dfs_wildcard(rev, star_node, next_idx, steps, visited) {
                    return true;
                }
            }
        }
        false
    }
}

pub fn build_srs_domain_matcher(domains: &[String], suffixes: &[String]) -> SrsDomainMatcher {
    let mut seen = HashSet::with_capacity(domains.len() + suffixes.len() * 2);
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(domains.len() + suffixes.len() * 2);

    let mut add_key = |raw: Vec<u8>| {
        if seen.insert(raw.clone()) {
            keys.push(raw);
        }
    };

    for d in domains {
        let d = d.trim().to_ascii_lowercase();
        let d = d.strip_suffix('.').unwrap_or(&d);
        if !d.is_empty() {
            add_key(d.bytes().rev().collect());
        }
    }
    for s in suffixes {
        let s = s.trim().to_ascii_lowercase();
        let s = s.strip_suffix('.').unwrap_or(&s);
        if s.is_empty() {
            continue;
        }
        let mut rev: Vec<u8> = s.bytes().rev().collect();
        if s.starts_with('.') {
            rev.push(SRS_PREFIX_LABEL);
        } else {
            rev.push(SRS_ROOT_LABEL);
        }
        add_key(rev);
    }

    if keys.is_empty() {
        return SrsDomainMatcher::default();
    }
    keys.sort();

    #[derive(Default)]
    struct TrieNode {
        edges: Vec<u8>,
        children: Vec<usize>,
        leaf: bool,
    }

    let mut nodes = vec![TrieNode::default()];
    for k in keys {
        let mut cur = 0usize;
        for b in k {
            let next_opt = if nodes[cur].edges.last().copied() == Some(b) {
                nodes[cur].children.last().copied()
            } else {
                None
            };
            if let Some(nxt) = next_opt {
                cur = nxt;
            } else {
                let nxt = nodes.len();
                nodes.push(TrieNode::default());
                nodes[cur].edges.push(b);
                nodes[cur].children.push(nxt);
                cur = nxt;
            }
        }
        nodes[cur].leaf = true;
    }

    let mut queue = Vec::with_capacity(nodes.len());
    queue.push(0usize);
    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();

    let set_bit = |bm: &mut Vec<u64>, idx: usize| {
        let word = idx >> 6;
        if bm.len() <= word {
            bm.resize(word + 1, 0);
        }
        bm[word] |= 1u64 << (idx & 63);
    };
    let ensure_word = |bm: &mut Vec<u64>, idx: usize| {
        let word = idx >> 6;
        if bm.len() <= word {
            bm.resize(word + 1, 0);
        }
    };

    let mut bm_bit = 0usize;
    let mut q_idx = 0usize;
    while q_idx < queue.len() {
        let nid = queue[q_idx];
        if nodes[nid].leaf {
            set_bit(&mut leaves, q_idx);
        } else {
            ensure_word(&mut leaves, q_idx);
        }
        let edges = nodes[nid].edges.clone();
        let children = nodes[nid].children.clone();
        for (ch, child) in edges.into_iter().zip(children) {
            ensure_word(&mut label_bitmap, bm_bit);
            bm_bit += 1;
            labels.push(ch);
            queue.push(child);
        }
        set_bit(&mut label_bitmap, bm_bit);
        bm_bit += 1;
        q_idx += 1;
    }

    SrsDomainMatcher::from_raw(leaves, label_bitmap, labels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matcher_exact_and_suffix() {
        let m = build_srs_domain_matcher(
            &["exact.example.com".into()],
            &["google.com".into(), ".ad.test".into()],
        );
        assert!(m.match_domain("exact.example.com"));
        assert!(!m.match_domain("sub.exact.example.com"));
        assert!(m.match_domain("google.com"));
        assert!(m.match_domain("www.google.com"));
        assert!(!m.match_domain("notgoogle.com"));
        assert!(m.match_domain("a.ad.test"));
        assert!(!m.match_domain("ad.test"));
    }
}
