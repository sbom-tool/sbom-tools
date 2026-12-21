//! Component index for efficient matching.
//!
//! This module provides indexing structures to reduce O(n²) fuzzy comparisons
//! by pre-normalizing and bucketing components for efficient candidate lookup.

use crate::model::{CanonicalId, Component, NormalizedSbom};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Pre-computed normalized data for a component.
#[derive(Debug, Clone)]
pub struct NormalizedEntry {
    /// Normalized PURL (if available)
    pub normalized_purl: Option<String>,
    /// Normalized component name (lowercase, separators normalized)
    pub normalized_name: String,
    /// Length of the normalized name (for length-based filtering)
    pub name_length: usize,
    /// Ecosystem extracted from PURL or inferred
    pub ecosystem: Option<String>,
    /// First 3 characters of normalized name (for prefix bucketing)
    pub prefix: String,
    /// Trigrams (3-character substrings) for fuzzy matching
    pub trigrams: Vec<String>,
    /// The names a component with a namespace can be found by: its
    /// qualified name ([`Component::qualified_name`]) in lower case, and
    /// that name without its leading elements while two or more are left.
    /// Empty for a name without a namespace.
    pub qualified_names: Vec<String>,
}

/// Index for efficient component candidate lookup.
///
/// Reduces the O(n·m) comparison to O(n·k) where k << m by:
/// 1. Grouping components by ecosystem
/// 2. Bucketing by name prefix
/// 3. Bucketing by trigrams (3-char substrings) for fuzzy matching
/// 4. Pre-normalizing names for fast comparison
///
/// Uses `Arc<CanonicalId>` internally for efficient cloning during index building.
pub struct ComponentIndex {
    /// Ecosystem -> list of component IDs in that ecosystem
    by_ecosystem: HashMap<String, Vec<Arc<CanonicalId>>>,
    /// Normalized name prefix (first 3 chars) -> component IDs
    by_prefix: HashMap<String, Vec<Arc<CanonicalId>>>,
    /// Trigram -> list of component IDs containing that trigram
    by_trigram: HashMap<String, Vec<Arc<CanonicalId>>>,
    /// Qualified name -> the components that go by it. Two spellings of
    /// one package (`commons-lang3` in a group, and
    /// `org.apache.commons:commons-lang3`) share no prefix and differ in
    /// length by more than the other lookups allow.
    by_qualified_name: HashMap<String, Vec<Arc<CanonicalId>>>,
    /// Pre-computed normalized data for each component
    entries: HashMap<Arc<CanonicalId>, NormalizedEntry>,
    /// All component IDs (for fallback)
    all_ids: Vec<Arc<CanonicalId>>,
    /// Ecosystem -> what the ranking of [`Self::find_candidates`] reads of
    /// the components in it.
    ranked_by_ecosystem: HashMap<String, RankBucket>,
    /// The number each trigram of the index goes by in a [`RankBucket`].
    trigram_numbers: HashMap<String, u32>,
}

/// The components of one ecosystem as the same-ecosystem ranking reads
/// them. The ranking orders the components whose names are of a similar
/// length by how many of their trigrams the source has, for every source
/// that found no exact match: a diff of two SBOMs with little in common
/// ranks every component of one against every component of the other.
///
/// So the bucket is laid out for that question. The components lie by name
/// length, which makes "of a similar length" a range of places. Each
/// trigram lists the places that have it, so a source counts its overlap
/// with the components that share a trigram with it and never looks at the
/// others. Ties are broken by a number, not by comparing two ids.
#[derive(Default)]
struct RankBucket {
    /// The components, by the length of their names.
    entries: Vec<RankEntry>,
    /// Trigram number -> where its places are in `posting_places`.
    postings: HashMap<u32, std::ops::Range<usize>>,
    /// For each trigram, the places in `entries` of the components whose
    /// names have it, in order. A name that has the trigram twice is there
    /// twice, as the trigram is twice in [`NormalizedEntry::trigrams`].
    posting_places: Vec<u32>,
}

/// A component on its way into a [`RankBucket`]: its id, the length of its
/// name and its trigrams by number.
type RankComponent = (Arc<CanonicalId>, usize, Vec<u32>);

struct RankEntry {
    id: Arc<CanonicalId>,
    name_length: usize,
    /// The component's place among the bucket's ids in order: the ranking
    /// breaks a tie by id, and compares this instead of the two strings.
    id_rank: u32,
}

impl RankBucket {
    /// Sort the components by name length, number them by id, and list the
    /// places of each trigram.
    fn build(components: &[RankComponent]) -> Self {
        let mut by_id: Vec<usize> = (0..components.len()).collect();
        by_id.sort_by(|&a, &b| components[a].0.value().cmp(components[b].0.value()));
        let mut id_ranks = vec![0u32; components.len()];
        for (rank, &at) in by_id.iter().enumerate() {
            id_ranks[at] = rank as u32;
        }

        let mut order: Vec<usize> = (0..components.len()).collect();
        order.sort_by_key(|&at| components[at].1);

        let mut entries = Vec::with_capacity(components.len());
        let mut places_of: HashMap<u32, Vec<u32>> = HashMap::new();
        for (place, &at) in order.iter().enumerate() {
            let (id, name_length, trigrams) = &components[at];
            for trigram in trigrams {
                places_of.entry(*trigram).or_default().push(place as u32);
            }
            entries.push(RankEntry {
                id: Arc::clone(id),
                name_length: *name_length,
                id_rank: id_ranks[at],
            });
        }

        let mut postings = HashMap::with_capacity(places_of.len());
        let mut posting_places = Vec::new();
        for (trigram, places) in places_of {
            let start = posting_places.len();
            posting_places.extend(places);
            postings.insert(trigram, start..posting_places.len());
        }
        Self {
            entries,
            postings,
            posting_places,
        }
    }
}

impl ComponentIndex {
    /// Build an index from an SBOM.
    ///
    /// Uses `Arc<CanonicalId>` internally to avoid expensive cloning of IDs
    /// across multiple index structures.
    #[must_use]
    pub fn build(sbom: &NormalizedSbom) -> Self {
        let mut by_ecosystem: HashMap<String, Vec<Arc<CanonicalId>>> = HashMap::new();
        let mut by_prefix: HashMap<String, Vec<Arc<CanonicalId>>> = HashMap::new();
        let mut by_trigram: HashMap<String, Vec<Arc<CanonicalId>>> = HashMap::new();
        let mut by_qualified_name: HashMap<String, Vec<Arc<CanonicalId>>> = HashMap::new();
        let mut entries: HashMap<Arc<CanonicalId>, NormalizedEntry> = HashMap::new();
        let mut all_ids: Vec<Arc<CanonicalId>> = Vec::new();
        let mut rank_components: HashMap<String, Vec<RankComponent>> = HashMap::new();
        let mut trigram_numbers: HashMap<String, u32> = HashMap::new();

        for (id, comp) in &sbom.components {
            let entry = Self::normalize_component(comp);
            // Wrap ID in Arc once - all subsequent "clones" are cheap reference count increments
            let arc_id = Arc::new(id.clone());

            // Index by ecosystem
            if let Some(ref eco) = entry.ecosystem {
                by_ecosystem
                    .entry(eco.clone())
                    .or_default()
                    .push(Arc::clone(&arc_id));

                let trigrams: Vec<u32> = entry
                    .trigrams
                    .iter()
                    .map(|trigram| {
                        let next = trigram_numbers.len() as u32;
                        *trigram_numbers.entry(trigram.clone()).or_insert(next)
                    })
                    .collect();
                rank_components.entry(eco.clone()).or_default().push((
                    Arc::clone(&arc_id),
                    entry.name_length,
                    trigrams,
                ));
            }

            // Index by name prefix
            if !entry.prefix.is_empty() {
                by_prefix
                    .entry(entry.prefix.clone())
                    .or_default()
                    .push(Arc::clone(&arc_id));
            }

            // Index by trigrams
            for trigram in &entry.trigrams {
                by_trigram
                    .entry(trigram.clone())
                    .or_default()
                    .push(Arc::clone(&arc_id));
            }

            for name in &entry.qualified_names {
                by_qualified_name
                    .entry(name.clone())
                    .or_default()
                    .push(Arc::clone(&arc_id));
            }

            entries.insert(Arc::clone(&arc_id), entry);
            all_ids.push(arc_id);
        }

        Self {
            by_ecosystem,
            by_prefix,
            by_trigram,
            by_qualified_name,
            entries,
            all_ids,
            ranked_by_ecosystem: rank_components
                .into_iter()
                .map(|(ecosystem, components)| (ecosystem, RankBucket::build(&components)))
                .collect(),
            trigram_numbers,
        }
    }

    /// Normalize a component for indexing.
    #[must_use]
    pub fn normalize_component(comp: &Component) -> NormalizedEntry {
        // Extract ecosystem from PURL
        let (ecosystem, normalized_purl) = comp.identifiers.purl.as_ref().map_or_else(
            || {
                // Try to infer ecosystem from component type or other fields
                // Convert Ecosystem enum to String for consistent comparison
                (
                    comp.ecosystem
                        .as_ref()
                        .map(std::string::ToString::to_string),
                    None,
                )
            },
            |purl| {
                let eco = Self::extract_ecosystem(purl);
                let normalized = Self::normalize_purl(purl);
                (eco, Some(normalized))
            },
        );

        // Normalize name
        let normalized_name = Self::normalize_name(&comp.name, ecosystem.as_deref());
        let name_length = normalized_name.len();
        let prefix = normalized_name.chars().take(3).collect::<String>();
        let trigrams = Self::compute_trigrams(&normalized_name);

        NormalizedEntry {
            normalized_purl,
            normalized_name,
            name_length,
            ecosystem,
            prefix,
            trigrams,
            qualified_names: Self::qualified_names(comp),
        }
    }

    /// The names a component with a namespace can be found by: see
    /// [`NormalizedEntry::qualified_names`].
    fn qualified_names(comp: &Component) -> Vec<String> {
        let name = comp.qualified_name().to_ascii_lowercase();
        if !name.contains('/') {
            return Vec::new();
        }
        let mut names = vec![name.clone()];
        let mut rest = name.as_str();
        while let Some((_, shorter)) = rest.split_once('/') {
            if !shorter.contains('/') {
                break;
            }
            names.push(shorter.to_string());
            rest = shorter;
        }
        names
    }

    /// Compute trigrams (3-character substrings) for a normalized name.
    ///
    /// Trigrams enable finding matches where only the middle or end differs,
    /// which prefix-based indexing would miss.
    fn compute_trigrams(name: &str) -> Vec<String> {
        if name.len() < 3 {
            // For very short names, use the name itself as a "trigram"
            return if name.is_empty() {
                vec![]
            } else {
                vec![name.to_string()]
            };
        }

        // Fast path: ASCII-only names (common for package names)
        // Avoids intermediate Vec<char> allocation
        if name.is_ascii() {
            return name
                .as_bytes()
                .windows(3)
                .map(|w| {
                    // SAFETY: name.is_ascii() was checked above, so all bytes are valid
                    // single-byte UTF-8 characters. Any 3-byte window is valid UTF-8.
                    unsafe { std::str::from_utf8_unchecked(w) }.to_string()
                })
                .collect();
        }

        // Slow path: Unicode names - need to collect chars first for windows()
        let chars: Vec<char> = name.chars().collect();
        if chars.len() < 3 {
            return vec![name.to_string()];
        }

        chars
            .windows(3)
            .map(|w| w.iter().collect::<String>())
            .collect()
    }

    /// Extract ecosystem from a PURL.
    fn extract_ecosystem(purl: &str) -> Option<String> {
        // PURL format: pkg:ecosystem/namespace/name@version
        if let Some(rest) = purl.strip_prefix("pkg:")
            && let Some(slash_pos) = rest.find('/')
        {
            return Some(rest[..slash_pos].to_lowercase());
        }
        None
    }

    /// Normalize a PURL for comparison.
    fn normalize_purl(purl: &str) -> String {
        // Basic normalization: lowercase and strip version qualifiers
        let purl_lower = purl.to_lowercase();
        // Remove version part for comparison if present
        if let Some(at_pos) = purl_lower.rfind('@') {
            purl_lower[..at_pos].to_string()
        } else {
            purl_lower
        }
    }

    /// Normalize a component name for comparison.
    ///
    /// Applies ecosystem-specific normalization rules:
    /// - `PyPI`: underscores, hyphens, dots are all equivalent (converted to hyphen)
    /// - Cargo: hyphens and underscores are equivalent (converted to underscore)
    /// - npm: lowercase only, preserves scope
    /// - Default: lowercase with underscore to hyphen conversion
    ///
    /// This is also used by LSH for consistent shingle computation.
    #[must_use]
    pub fn normalize_name(name: &str, ecosystem: Option<&str>) -> String {
        let mut normalized = name.to_lowercase();

        // Apply ecosystem-specific normalization
        match ecosystem {
            Some("pypi") => {
                // Python: underscores, hyphens, dots are equivalent
                normalized = normalized.replace(['_', '.'], "-");
            }
            Some("cargo") => {
                // Rust: hyphens and underscores are equivalent
                normalized = normalized.replace('-', "_");
            }
            Some("npm") => {
                // npm: already lowercase, preserve scope
                // Nothing special needed
            }
            _ => {
                // Default: just lowercase, normalize common separators
                normalized = normalized.replace('_', "-");
            }
        }

        // Collapse multiple separators
        while normalized.contains("--") {
            normalized = normalized.replace("--", "-");
        }

        normalized
    }

    /// Get normalized entry for a component.
    #[must_use]
    pub fn get_entry(&self, id: &CanonicalId) -> Option<&NormalizedEntry> {
        // Arc<T>: Borrow<T> allows HashMap lookup with &CanonicalId
        self.entries.get(id)
    }

    /// Get components by ecosystem.
    ///
    /// Returns cloned `CanonicalIds` for API stability. The internal storage uses Arc
    /// to avoid expensive cloning during index building.
    #[must_use]
    pub fn get_by_ecosystem(&self, ecosystem: &str) -> Option<Vec<CanonicalId>> {
        self.by_ecosystem
            .get(ecosystem)
            .map(|v| v.iter().map(|arc| (**arc).clone()).collect())
    }

    /// Find candidate matches for a component.
    ///
    /// Returns a list of component IDs that are likely matches, ordered by likelihood.
    /// Uses ecosystem and prefix-based filtering to reduce candidates.
    ///
    /// Returns cloned `CanonicalIds` for API stability. The internal storage uses Arc
    /// to avoid expensive cloning during index building.
    #[must_use]
    pub fn find_candidates(
        &self,
        source_id: &CanonicalId,
        source_entry: &NormalizedEntry,
        max_candidates: usize,
        max_length_diff: usize,
    ) -> Vec<CanonicalId> {
        let mut candidates: Vec<Arc<CanonicalId>> = Vec::new();
        let mut seen: HashSet<Arc<CanonicalId>> = HashSet::new();

        // Priority 0: the components that go by one of the source's
        // qualified names. No length filter: the two spellings of one
        // package differ by the length of the namespace.
        for name in &source_entry.qualified_names {
            for id in self.by_qualified_name.get(name).into_iter().flatten() {
                if id.as_ref() != source_id && seen.insert(Arc::clone(id)) {
                    candidates.push(Arc::clone(id));
                }
            }
        }

        // Priority 1: Same ecosystem candidates.
        //
        // Rank by trigram overlap with the source *before* the global
        // truncate(max_candidates), so the true match survives when an
        // ecosystem bucket is larger than max_candidates (insertion order would
        // otherwise cut the real match purely by where it landed in the SBOM).
        if let Some(ref eco) = source_entry.ecosystem
            && let Some(bucket) = self.ranked_by_ecosystem.get(eco)
        {
            // The source's trigrams by number, each once. One the index has
            // never seen overlaps with nothing.
            let mut source_trigrams: Vec<u32> = source_entry
                .trigrams
                .iter()
                .filter_map(|trigram| self.trigram_numbers.get(trigram).copied())
                .collect();
            source_trigrams.sort_unstable();
            source_trigrams.dedup();

            // The components whose names are of a similar length lie
            // together.
            let shortest = source_entry.name_length.saturating_sub(max_length_diff);
            let longest = source_entry.name_length.saturating_add(max_length_diff);
            let first = bucket
                .entries
                .partition_point(|entry| entry.name_length < shortest);
            let last = first
                + bucket.entries[first..].partition_point(|entry| entry.name_length <= longest);

            // How many of each one's trigrams the source has, counted from
            // the source's side: only a component that shares a trigram
            // with the source is touched.
            let mut overlaps = vec![0u32; last - first];
            let mut sharing: Vec<u32> = Vec::new();
            for trigram in &source_trigrams {
                let Some(places) = bucket.postings.get(trigram) else {
                    continue;
                };
                for &place in &bucket.posting_places[places.clone()] {
                    if (first..last).contains(&(place as usize)) {
                        let overlap = &mut overlaps[place as usize - first];
                        if *overlap == 0 {
                            sharing.push(place);
                        }
                        *overlap += 1;
                    }
                }
            }

            // Higher overlap first; ties broken by ID for deterministic
            // output. A key is the overlap, the id's rank and the place: it
            // orders as `(overlap descending, id)` does.
            let key = |place: u32| {
                (
                    std::cmp::Reverse(overlaps[place as usize - first]),
                    bucket.entries[place as usize].id_rank,
                    place,
                )
            };
            let mut ranked: Vec<(std::cmp::Reverse<u32>, u32, u32)> =
                sharing.iter().map(|&place| key(place)).collect();

            // The source itself and the candidates already found are not
            // candidates. They are few, so they are taken out of the top of
            // the ranking, which is read that much further, and no id is
            // compared for the rest of the bucket.
            let wanted = max_candidates.saturating_add(seen.len() + 1);
            if ranked.len() < wanted {
                // Too few share a trigram with the source: the others of a
                // similar length follow them, in the order of their ids.
                ranked.extend(
                    (first..last)
                        .filter(|place| overlaps[place - first] == 0)
                        .map(|place| key(place as u32)),
                );
            }

            // Only the top of the ranking survives the final truncate, so
            // select-then-sort just that prefix instead of sorting the
            // whole of it.
            let keep = wanted.min(ranked.len());
            if keep > 0 {
                if keep < ranked.len() {
                    ranked.select_nth_unstable(keep - 1);
                    ranked.truncate(keep);
                }
                ranked.sort_unstable();
                let mut taken = 0;
                for (_, _, place) in ranked {
                    if taken == max_candidates {
                        break;
                    }
                    let id = &bucket.entries[place as usize].id;
                    if id.as_ref() != source_id && seen.insert(Arc::clone(id)) {
                        candidates.push(Arc::clone(id));
                        taken += 1;
                    }
                }
            }
        }

        // Priority 2: Same prefix candidates (cross-ecosystem fallback)
        if candidates.len() < max_candidates
            && !source_entry.prefix.is_empty()
            && let Some(ids) = self.by_prefix.get(&source_entry.prefix)
        {
            for id in ids {
                if id.as_ref() != source_id
                    && !seen.contains(id)
                    && let Some(entry) = self.entries.get(id.as_ref())
                {
                    let len_diff = (source_entry.name_length as i32 - entry.name_length as i32)
                        .unsigned_abs() as usize;
                    if len_diff <= max_length_diff {
                        candidates.push(Arc::clone(id));
                        seen.insert(Arc::clone(id));
                    }
                }
                if candidates.len() >= max_candidates {
                    break;
                }
            }
        }

        // Priority 3: Similar prefixes (1-char difference in prefix)
        // Iterated in sorted prefix order so truncation is deterministic
        //
        // The first two characters, not the first two bytes: a prefix is up
        // to three characters, and a cut at the second byte is inside a
        // letter of more than one ("möbius", "日本語").
        let prefix_2: String = source_entry.prefix.chars().take(2).collect();
        if candidates.len() < max_candidates && prefix_2.chars().count() == 2 {
            let mut similar_prefixes: Vec<_> = self
                .by_prefix
                .iter()
                .filter(|(prefix, _)| {
                    prefix.starts_with(prefix_2.as_str()) && *prefix != &source_entry.prefix
                })
                .collect();
            similar_prefixes.sort_by(|a, b| a.0.cmp(b.0));

            for (_prefix, ids) in similar_prefixes {
                for id in ids {
                    if id.as_ref() != source_id
                        && !seen.contains(id)
                        && let Some(entry) = self.entries.get(id.as_ref())
                    {
                        let len_diff = (source_entry.name_length as i32 - entry.name_length as i32)
                            .unsigned_abs() as usize;
                        if len_diff <= max_length_diff {
                            candidates.push(Arc::clone(id));
                            seen.insert(Arc::clone(id));
                        }
                    }
                    if candidates.len() >= max_candidates {
                        break;
                    }
                }
                if candidates.len() >= max_candidates {
                    break;
                }
            }
        }

        // Priority 4: Trigram-based matching (catches middle/end differences)
        // Find components that share multiple trigrams with the source
        if candidates.len() < max_candidates && !source_entry.trigrams.is_empty() {
            // Count trigram overlap for each candidate
            let mut trigram_scores: HashMap<Arc<CanonicalId>, usize> = HashMap::new();

            for trigram in &source_entry.trigrams {
                if let Some(ids) = self.by_trigram.get(trigram) {
                    for id in ids {
                        if id.as_ref() != source_id && !seen.contains(id) {
                            *trigram_scores.entry(Arc::clone(id)).or_default() += 1;
                        }
                    }
                }
            }

            // Require at least 2 shared trigrams (or 1 for very short names)
            let min_shared = if source_entry.trigrams.len() <= 2 {
                1
            } else {
                2
            };

            // Sort by trigram overlap count (descending), breaking ties by ID
            // so truncation is deterministic
            let mut scored: Vec<_> = trigram_scores
                .into_iter()
                .filter(|(_, count)| *count >= min_shared)
                .collect();
            scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.value().cmp(b.0.value())));

            for (id, _score) in scored {
                if candidates.len() >= max_candidates {
                    break;
                }
                if let Some(entry) = self.entries.get(id.as_ref()) {
                    let len_diff = (source_entry.name_length as i32 - entry.name_length as i32)
                        .unsigned_abs() as usize;
                    if len_diff <= max_length_diff {
                        candidates.push(Arc::clone(&id));
                        seen.insert(id);
                    }
                }
            }
        }

        // Truncate to max_candidates and convert to owned CanonicalIds
        candidates.truncate(max_candidates);
        candidates.into_iter().map(|arc| (*arc).clone()).collect()
    }

    /// Get all component IDs (for fallback full scan).
    ///
    /// Returns cloned `CanonicalIds` for API stability.
    #[must_use]
    pub fn all_ids(&self) -> Vec<CanonicalId> {
        self.all_ids.iter().map(|arc| (**arc).clone()).collect()
    }

    /// Get the number of indexed components.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Find candidates for multiple source components in parallel.
    ///
    /// This is significantly faster than calling `find_candidates` sequentially
    /// for large SBOMs (1000+ components). Uses rayon for parallel iteration.
    ///
    /// Returns a vector of (`source_id`, candidates) pairs in the same order as input.
    #[must_use]
    pub fn find_candidates_parallel<'a>(
        &self,
        sources: &[(&'a CanonicalId, &NormalizedEntry)],
        max_candidates: usize,
        max_length_diff: usize,
    ) -> Vec<(&'a CanonicalId, Vec<CanonicalId>)> {
        sources
            .par_iter()
            .map(|(source_id, source_entry)| {
                let candidates =
                    self.find_candidates(source_id, source_entry, max_candidates, max_length_diff);
                (*source_id, candidates)
            })
            .collect()
    }

    /// Find candidates for all components in another index in parallel.
    ///
    /// Useful for diffing two SBOMs: build an index from the new SBOM,
    /// then find candidates for all components from the old SBOM.
    #[must_use]
    pub fn find_all_candidates_from(
        &self,
        other: &Self,
        max_candidates: usize,
        max_length_diff: usize,
    ) -> Vec<(CanonicalId, Vec<CanonicalId>)> {
        let sources: Vec<_> = other.entries.iter().collect();

        sources
            .par_iter()
            .map(|(source_id, source_entry)| {
                let candidates =
                    self.find_candidates(source_id, source_entry, max_candidates, max_length_diff);
                // Clone the inner CanonicalId from the Arc
                ((*source_id).as_ref().clone(), candidates)
            })
            .collect::<Vec<_>>()
    }

    /// Get statistics about the index.
    pub fn stats(&self) -> IndexStats {
        let ecosystems = self.by_ecosystem.len();
        let prefixes = self.by_prefix.len();
        let trigrams = self.by_trigram.len();
        let avg_per_ecosystem = self
            .by_ecosystem
            .values()
            .map(std::vec::Vec::len)
            .sum::<usize>()
            .checked_div(ecosystems)
            .unwrap_or(0);
        let avg_per_prefix = self
            .by_prefix
            .values()
            .map(std::vec::Vec::len)
            .sum::<usize>()
            .checked_div(prefixes)
            .unwrap_or(0);
        let avg_per_trigram = self
            .by_trigram
            .values()
            .map(std::vec::Vec::len)
            .sum::<usize>()
            .checked_div(trigrams)
            .unwrap_or(0);

        IndexStats {
            total_components: self.entries.len(),
            ecosystems,
            prefixes,
            trigrams,
            avg_per_ecosystem,
            avg_per_prefix,
            avg_per_trigram,
        }
    }

    /// Compute trigram similarity between two entries (Jaccard coefficient).
    ///
    /// Returns a value between 0.0 and 1.0 where 1.0 means identical trigram sets.
    #[must_use]
    pub fn trigram_similarity(entry_a: &NormalizedEntry, entry_b: &NormalizedEntry) -> f64 {
        if entry_a.trigrams.is_empty() || entry_b.trigrams.is_empty() {
            return 0.0;
        }

        let set_a: HashSet<_> = entry_a.trigrams.iter().collect();
        let set_b: HashSet<_> = entry_b.trigrams.iter().collect();

        let intersection = set_a.intersection(&set_b).count();
        let union = set_a.union(&set_b).count();

        if union == 0 {
            0.0
        } else {
            intersection as f64 / union as f64
        }
    }
}

/// Statistics about the component index.
#[derive(Debug, Clone)]
pub struct IndexStats {
    /// Total number of indexed components
    pub total_components: usize,
    /// Number of unique ecosystems
    pub ecosystems: usize,
    /// Number of unique prefixes
    pub prefixes: usize,
    /// Number of unique trigrams
    pub trigrams: usize,
    /// Average components per ecosystem
    pub avg_per_ecosystem: usize,
    /// Average components per prefix
    pub avg_per_prefix: usize,
    /// Average components per trigram
    pub avg_per_trigram: usize,
}

/// Batch candidate generator that combines multiple indexing strategies.
///
/// For best recall, combines:
/// 1. `ComponentIndex` (ecosystem, prefix, trigram-based)
/// 2. LSH index (for large SBOMs, catches approximate matches)
/// 3. Cross-ecosystem mappings (optional)
///
/// The candidates from each source are deduplicated and merged under a
/// shared per-source budget: `max_candidates` bounds the TOTAL across all
/// three strategies. Ranked index candidates fill the budget first; LSH and
/// cross-ecosystem only top up whatever room remains. (Letting each strategy
/// add its own quota on top of a full index list flooded downstream scoring
/// with up to 1.75× the configured budget — measured as a 30×+ slowdown on
/// large single-ecosystem SBOMs.)
pub struct BatchCandidateGenerator {
    /// Primary component index
    component_index: ComponentIndex,
    /// Optional LSH index for large SBOMs
    lsh_index: Option<super::lsh::LshIndex>,
    /// Optional cross-ecosystem database
    cross_ecosystem_db: Option<super::cross_ecosystem::CrossEcosystemDb>,
    /// Configuration
    config: BatchCandidateConfig,
}

/// Configuration for batch candidate generation.
#[derive(Debug, Clone)]
pub struct BatchCandidateConfig {
    /// Maximum total candidates per source component across all strategies
    /// (index + LSH + cross-ecosystem combined)
    pub max_candidates: usize,
    /// Maximum name length difference
    pub max_length_diff: usize,
    /// Minimum SBOM size to enable LSH (smaller SBOMs don't benefit)
    pub lsh_threshold: usize,
    /// Enable cross-ecosystem matching
    pub enable_cross_ecosystem: bool,
}

impl Default for BatchCandidateConfig {
    fn default() -> Self {
        Self {
            // Keep in lockstep with LargeSbomConfig::default().max_candidates
            // so standalone generator users get the engine's budget.
            max_candidates: 50,
            max_length_diff: 5,
            lsh_threshold: 500, // Only use LSH for SBOMs with 500+ components
            enable_cross_ecosystem: true,
        }
    }
}

/// Result of batch candidate generation.
#[derive(Debug)]
pub struct BatchCandidateResult {
    /// Source component ID
    pub source_id: CanonicalId,
    /// Candidates from component index
    pub index_candidates: Vec<CanonicalId>,
    /// Additional candidates from LSH (not in `index_candidates`)
    pub lsh_candidates: Vec<CanonicalId>,
    /// Cross-ecosystem candidates (if different ecosystems)
    pub cross_ecosystem_candidates: Vec<CanonicalId>,
    /// Total unique candidates
    pub total_unique: usize,
}

impl BatchCandidateGenerator {
    /// Create a new batch candidate generator from an SBOM.
    #[must_use]
    pub fn build(sbom: &NormalizedSbom, config: BatchCandidateConfig) -> Self {
        let component_index = ComponentIndex::build(sbom);

        // Only build LSH index for large SBOMs
        let lsh_index = if sbom.component_count() >= config.lsh_threshold {
            Some(super::lsh::LshIndex::build(
                sbom,
                super::lsh::LshConfig::default(),
            ))
        } else {
            None
        };

        // Optionally load cross-ecosystem database
        let cross_ecosystem_db = if config.enable_cross_ecosystem {
            Some(super::cross_ecosystem::CrossEcosystemDb::with_builtin_mappings())
        } else {
            None
        };

        Self {
            component_index,
            lsh_index,
            cross_ecosystem_db,
            config,
        }
    }

    /// Generate candidates for a single component.
    pub fn find_candidates(
        &self,
        source_id: &CanonicalId,
        source_component: &Component,
    ) -> BatchCandidateResult {
        let mut seen: HashSet<CanonicalId> = HashSet::new();

        // Get normalized entry for the source
        let source_entry = self.component_index.get_entry(source_id).map_or_else(
            || {
                // Build entry on the fly if not in our index (source from different SBOM)
                ComponentIndex::normalize_component(source_component)
            },
            NormalizedEntry::clone,
        );

        // 1. Component index candidates
        let index_candidates = self.component_index.find_candidates(
            source_id,
            &source_entry,
            self.config.max_candidates,
            self.config.max_length_diff,
        );
        for id in &index_candidates {
            seen.insert(id.clone());
        }

        // 2. LSH candidates (additional ones not found by component index).
        // Only fill whatever room the ranked index candidates left in the
        // per-source budget, still bounded by the historical max/2 share.
        let lsh_budget = self
            .config
            .max_candidates
            .saturating_sub(seen.len())
            .min(self.config.max_candidates / 2);
        let lsh_candidates: Vec<CanonicalId> =
            self.lsh_index.as_ref().map_or_else(Vec::new, |lsh| {
                let candidates: Vec<_> = lsh
                    .find_candidates(source_component)
                    .into_iter()
                    .filter(|id| id != source_id && !seen.contains(id))
                    .take(lsh_budget)
                    .collect();
                for id in &candidates {
                    seen.insert(id.clone());
                }
                candidates
            });

        // 3. Cross-ecosystem candidates, from the budget room still left,
        // bounded by the historical max/4 share.
        let cross_eco_budget = self
            .config
            .max_candidates
            .saturating_sub(seen.len())
            .min(self.config.max_candidates / 4);
        let cross_ecosystem_candidates: Vec<CanonicalId> = if let (Some(db), Some(eco)) =
            (&self.cross_ecosystem_db, &source_component.ecosystem)
        {
            let candidates: Vec<_> = db
                .find_equivalents(eco, &source_component.name)
                .into_iter()
                .flat_map(|m| {
                    // Look up components with these names in our index
                    let target_eco_str = m.target_ecosystem.to_string().to_lowercase();
                    self.component_index
                        .get_by_ecosystem(&target_eco_str)
                        .unwrap_or_default()
                })
                .filter(|id| id != source_id && !seen.contains(id))
                .take(cross_eco_budget)
                .collect();
            for id in &candidates {
                seen.insert(id.clone());
            }
            candidates
        } else {
            Vec::new()
        };

        let total_unique = seen.len();

        BatchCandidateResult {
            source_id: source_id.clone(),
            index_candidates,
            lsh_candidates,
            cross_ecosystem_candidates,
            total_unique,
        }
    }

    /// Generate candidates for multiple components in parallel.
    #[must_use]
    pub fn find_candidates_batch(
        &self,
        sources: &[(&CanonicalId, &Component)],
    ) -> Vec<BatchCandidateResult> {
        sources
            .par_iter()
            .map(|(id, comp)| self.find_candidates(id, comp))
            .collect()
    }

    /// Get all unique candidates (deduplicated across all strategies).
    #[must_use]
    pub fn all_candidates(
        &self,
        source_id: &CanonicalId,
        source_component: &Component,
    ) -> Vec<CanonicalId> {
        let result = self.find_candidates(source_id, source_component);
        let mut all: Vec<_> = result.index_candidates;
        all.extend(result.lsh_candidates);
        all.extend(result.cross_ecosystem_candidates);
        all
    }

    /// Get the underlying component index.
    #[must_use]
    pub const fn component_index(&self) -> &ComponentIndex {
        &self.component_index
    }

    /// Check if LSH is enabled.
    #[must_use]
    pub const fn has_lsh(&self) -> bool {
        self.lsh_index.is_some()
    }

    /// Check if cross-ecosystem matching is enabled.
    #[must_use]
    pub const fn has_cross_ecosystem(&self) -> bool {
        self.cross_ecosystem_db.is_some()
    }

    /// Get statistics about the generator.
    pub fn stats(&self) -> BatchCandidateStats {
        BatchCandidateStats {
            index_stats: self.component_index.stats(),
            lsh_enabled: self.lsh_index.is_some(),
            lsh_stats: self.lsh_index.as_ref().map(super::lsh::LshIndex::stats),
            cross_ecosystem_enabled: self.cross_ecosystem_db.is_some(),
        }
    }
}

/// Statistics about the batch candidate generator.
#[derive(Debug)]
pub struct BatchCandidateStats {
    /// Component index statistics
    pub index_stats: IndexStats,
    /// Whether LSH is enabled
    pub lsh_enabled: bool,
    /// LSH statistics (if enabled)
    pub lsh_stats: Option<super::lsh::LshIndexStats>,
    /// Whether cross-ecosystem matching is enabled
    pub cross_ecosystem_enabled: bool,
}

/// A lazily-built component index that only constructs the index on first use.
///
/// This is useful when the index might not be needed (e.g., when doing simple
/// exact-match only comparisons), or when construction should be deferred.
pub struct LazyComponentIndex {
    /// The SBOM to index (stored for deferred building)
    sbom: Option<std::sync::Arc<NormalizedSbom>>,
    /// The built index (populated on first access)
    index: std::sync::OnceLock<ComponentIndex>,
}

impl LazyComponentIndex {
    /// Create a new lazy index that will build from the given SBOM on first access.
    #[must_use]
    pub const fn new(sbom: std::sync::Arc<NormalizedSbom>) -> Self {
        Self {
            sbom: Some(sbom),
            index: std::sync::OnceLock::new(),
        }
    }

    /// Create a lazy index from an already-built `ComponentIndex`.
    #[must_use]
    pub fn from_index(index: ComponentIndex) -> Self {
        let lazy = Self {
            sbom: None,
            index: std::sync::OnceLock::new(),
        };
        let _ = lazy.index.set(index);
        lazy
    }

    /// Get the index, building it if necessary.
    ///
    /// This is safe to call from multiple threads - the index will only
    /// be built once.
    pub fn get(&self) -> &ComponentIndex {
        self.index.get_or_init(|| {
            self.sbom.as_ref().map_or_else(
                || {
                    // Empty index as fallback (shouldn't happen in normal use)
                    ComponentIndex::build(&NormalizedSbom::default())
                },
                |sbom| ComponentIndex::build(sbom),
            )
        })
    }

    /// Check if the index has been built yet.
    pub fn is_built(&self) -> bool {
        self.index.get().is_some()
    }

    /// Get the index if already built, without triggering a build.
    pub fn try_get(&self) -> Option<&ComponentIndex> {
        self.index.get()
    }
}

impl std::ops::Deref for LazyComponentIndex {
    type Target = ComponentIndex;

    fn deref(&self) -> &Self::Target {
        self.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DocumentMetadata, Ecosystem};

    fn make_component(name: &str, purl: Option<&str>) -> Component {
        let mut comp = Component::new(name.to_string(), format!("test-{name}"));
        comp.version = Some("1.0.0".to_string());
        comp.identifiers.purl = purl.map(|s| s.to_string());
        // Convert extracted ecosystem string to Ecosystem enum
        comp.ecosystem = purl
            .and_then(ComponentIndex::extract_ecosystem)
            .map(|eco_str| Ecosystem::from_purl_type(&eco_str));
        comp
    }

    /// The same-ecosystem ranking as it is defined: every component of the
    /// source's ecosystem within the length difference that is not a
    /// candidate already, by the number of its trigrams the source has,
    /// then by id.
    fn ranked_plainly(
        index: &ComponentIndex,
        source_id: &CanonicalId,
        source: &NormalizedEntry,
        already_found: &HashSet<CanonicalId>,
        max_candidates: usize,
        max_length_diff: usize,
    ) -> Vec<CanonicalId> {
        let source_trigrams: HashSet<&str> = source.trigrams.iter().map(String::as_str).collect();
        let ecosystem = source.ecosystem.as_ref().expect("an ecosystem");
        let mut ranked: Vec<(usize, &CanonicalId)> = index
            .by_ecosystem
            .get(ecosystem)
            .into_iter()
            .flatten()
            .filter(|id| id.as_ref() != source_id && !already_found.contains(id.as_ref()))
            .filter_map(|id| {
                let entry = &index.entries[id];
                (source.name_length.abs_diff(entry.name_length) <= max_length_diff).then(|| {
                    let overlap = entry
                        .trigrams
                        .iter()
                        .filter(|trigram| source_trigrams.contains(trigram.as_str()))
                        .count();
                    (overlap, id.as_ref())
                })
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.value().cmp(b.1.value())));
        ranked.truncate(max_candidates);
        ranked.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// Names over a small alphabet, so that trigrams repeat within a name
    /// ("aaab-aaa") and between names; some short, some not ASCII.
    fn generated_sbom(seed: u64, count: usize, tag: &str) -> NormalizedSbom {
        let mut state = seed;
        let mut next = |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) as usize) % bound
        };
        let alphabet = ['a', 'b', 'c', '-', 'x', 'ñ'];
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
        for number in 0..count {
            let length = 1 + next(14);
            let name: String = (0..length)
                .map(|_| alphabet[next(alphabet.len())])
                .collect();
            let ecosystem = ["npm", "pypi"][next(2)];
            let mut component = Component::new(name.clone(), format!("{tag}-{number}"));
            component.version = Some("1.0.0".to_string());
            component.identifiers.purl = Some(format!("pkg:{ecosystem}/{name}@1.0.0"));
            component.ecosystem = Some(Ecosystem::from_purl_type(ecosystem));
            sbom.add_component(component);
        }
        sbom
    }

    /// The ranking reads trigrams as sorted numbers. It gives the candidates
    /// the plain computation gives, in the same order: for a source of the
    /// index and for one of another SBOM (whose trigrams the index may not
    /// know), whether the ranking is cut short or not.
    #[test]
    fn the_ecosystem_ranking_is_the_plain_ranking() {
        let indexed = generated_sbom(7, 400, "new");
        let other = generated_sbom(99, 120, "old");
        let index = ComponentIndex::build(&indexed);

        let mut compared = 0;
        for (sbom, own) in [(&indexed, true), (&other, false)] {
            for (id, component) in &sbom.components {
                let entry = if own {
                    index.get_entry(id).expect("indexed").clone()
                } else {
                    ComponentIndex::normalize_component(component)
                };
                assert!(entry.qualified_names.is_empty(), "no namespace in play");
                for (max_candidates, max_length_diff) in [(5, 2), (25, 4), (1000, 3)] {
                    let expected = ranked_plainly(
                        &index,
                        id,
                        &entry,
                        &HashSet::new(),
                        max_candidates,
                        max_length_diff,
                    );
                    let found = index.find_candidates(id, &entry, max_candidates, max_length_diff);
                    // The ranked candidates come first; the lookups by
                    // prefix and by trigram fill what room is left.
                    assert_eq!(
                        found[..expected.len().min(found.len())],
                        expected[..],
                        "{} ({max_candidates} candidates, length difference {max_length_diff})",
                        component.name
                    );
                    compared += expected.len();
                }
            }
        }
        assert!(compared > 10_000, "the ranking was exercised: {compared}");
    }

    /// A component found by its qualified name is a candidate before the
    /// ranking and is not ranked again: the ranking gives the next best in
    /// its place.
    #[test]
    fn the_ecosystem_ranking_leaves_out_the_candidates_already_found() {
        let mut indexed = NormalizedSbom::new(DocumentMetadata::default());
        for number in 0..60 {
            let name = format!("widget-{number:02}");
            let mut component = Component::new(name.clone(), format!("new-{number}"));
            component.version = Some("1.0.0".to_string());
            component.group = Some("org.acme".to_string());
            component.identifiers.purl = Some(format!("pkg:maven/org.acme/{name}@1.0.0"));
            component.ecosystem = Some(Ecosystem::from_purl_type("maven"));
            indexed.add_component(component);
        }
        let index = ComponentIndex::build(&indexed);

        let mut compared = 0;
        for number in 0..60 {
            // The other spelling of one package: the group in the name.
            let mut source = Component::new(
                format!("org.acme:widget-{number:02}"),
                format!("old-{number}"),
            );
            source.version = Some("1.0.0".to_string());
            source.ecosystem = Some(Ecosystem::from_purl_type("maven"));
            let source_id = source.canonical_id.clone();
            let entry = ComponentIndex::normalize_component(&source);
            assert!(!entry.qualified_names.is_empty());

            let by_name: HashSet<CanonicalId> = index
                .entries
                .iter()
                .filter(|(_, other)| {
                    other
                        .qualified_names
                        .iter()
                        .any(|name| entry.qualified_names.contains(name))
                })
                .map(|(id, _)| id.as_ref().clone())
                .collect();
            assert_eq!(by_name.len(), 1, "the package under its other spelling");

            for (max_candidates, max_length_diff) in [(3, 30), (10, 30), (1000, 30)] {
                let found =
                    index.find_candidates(&source_id, &entry, max_candidates, max_length_diff);
                let unique: HashSet<&CanonicalId> = found.iter().collect();
                assert_eq!(unique.len(), found.len(), "no candidate twice");
                assert!(by_name.contains(&found[0]), "found by name first");

                let expected = ranked_plainly(
                    &index,
                    &source_id,
                    &entry,
                    &by_name,
                    max_candidates,
                    max_length_diff,
                );
                // The limit is on the candidates in all, so the last of
                // the ranking gives way to the one found by name.
                let ranked = &found[1..];
                assert!(ranked.len() >= expected.len().saturating_sub(1));
                assert_eq!(ranked[..], expected[..ranked.len()]);
                compared += ranked.len();
            }
        }
        assert!(compared > 1_000, "the ranking was exercised: {compared}");
    }

    #[test]
    fn test_extract_ecosystem() {
        assert_eq!(
            ComponentIndex::extract_ecosystem("pkg:pypi/requests@2.28.0"),
            Some("pypi".to_string())
        );
        assert_eq!(
            ComponentIndex::extract_ecosystem("pkg:npm/@angular/core@14.0.0"),
            Some("npm".to_string())
        );
        assert_eq!(
            ComponentIndex::extract_ecosystem("pkg:cargo/serde@1.0.0"),
            Some("cargo".to_string())
        );
    }

    #[test]
    fn test_normalize_name_pypi() {
        assert_eq!(
            ComponentIndex::normalize_name("Python_Dateutil", Some("pypi")),
            "python-dateutil"
        );
        assert_eq!(
            ComponentIndex::normalize_name("Some.Package", Some("pypi")),
            "some-package"
        );
    }

    #[test]
    fn test_normalize_name_cargo() {
        assert_eq!(
            ComponentIndex::normalize_name("serde-json", Some("cargo")),
            "serde_json"
        );
    }

    #[test]
    fn test_build_index() {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        let comp1 = make_component("requests", Some("pkg:pypi/requests@2.28.0"));
        let comp2 = make_component("urllib3", Some("pkg:pypi/urllib3@1.26.0"));
        let comp3 = make_component("serde", Some("pkg:cargo/serde@1.0.0"));

        sbom.add_component(comp1);
        sbom.add_component(comp2);
        sbom.add_component(comp3);

        let index = ComponentIndex::build(&sbom);

        assert_eq!(index.len(), 3);
        assert_eq!(index.by_ecosystem.get("pypi").map(|v| v.len()), Some(2));
        assert_eq!(index.by_ecosystem.get("cargo").map(|v| v.len()), Some(1));
    }

    #[test]
    fn test_find_candidates_same_ecosystem() {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        let comp1 = make_component("requests", Some("pkg:pypi/requests@2.28.0"));
        let comp2 = make_component("urllib3", Some("pkg:pypi/urllib3@1.26.0"));
        let comp3 = make_component("flask", Some("pkg:pypi/flask@2.0.0"));
        let comp4 = make_component("serde", Some("pkg:cargo/serde@1.0.0"));

        sbom.add_component(comp1.clone());
        sbom.add_component(comp2);
        sbom.add_component(comp3);
        sbom.add_component(comp4);

        let index = ComponentIndex::build(&sbom);

        // Get the ID for requests
        let requests_id = sbom
            .components
            .keys()
            .find(|id| {
                sbom.components
                    .get(*id)
                    .map(|c| c.name == "requests")
                    .unwrap_or(false)
            })
            .unwrap();

        let entry = index.get_entry(requests_id).unwrap();
        let candidates = index.find_candidates(requests_id, entry, 10, 5);

        // Should find pypi packages, not cargo packages
        assert!(candidates.len() >= 2);
        for cand_id in &candidates {
            let cand_entry = index.get_entry(cand_id).unwrap();
            assert_eq!(cand_entry.ecosystem, Some("pypi".to_string()));
        }
    }

    #[test]
    fn test_compute_trigrams() {
        // Normal case
        let trigrams = ComponentIndex::compute_trigrams("lodash");
        assert_eq!(trigrams, vec!["lod", "oda", "das", "ash"]);

        // Short name (< 3 chars)
        let trigrams = ComponentIndex::compute_trigrams("ab");
        assert_eq!(trigrams, vec!["ab"]);

        // Empty name
        let trigrams = ComponentIndex::compute_trigrams("");
        assert!(trigrams.is_empty());

        // Exactly 3 chars
        let trigrams = ComponentIndex::compute_trigrams("abc");
        assert_eq!(trigrams, vec!["abc"]);
    }

    #[test]
    fn test_trigram_similarity() {
        let entry_a = NormalizedEntry {
            normalized_purl: None,
            normalized_name: "lodash".to_string(),
            name_length: 6,
            ecosystem: None,
            prefix: "lod".to_string(),
            trigrams: vec![
                "lod".to_string(),
                "oda".to_string(),
                "das".to_string(),
                "ash".to_string(),
            ],
            qualified_names: Vec::new(),
        };

        let entry_b = NormalizedEntry {
            normalized_purl: None,
            normalized_name: "lodash-es".to_string(),
            name_length: 9,
            ecosystem: None,
            prefix: "lod".to_string(),
            trigrams: vec![
                "lod".to_string(),
                "oda".to_string(),
                "das".to_string(),
                "ash".to_string(),
                "sh-".to_string(),
                "h-e".to_string(),
                "-es".to_string(),
            ],
            qualified_names: Vec::new(),
        };

        let similarity = ComponentIndex::trigram_similarity(&entry_a, &entry_b);
        // lodash has 4 trigrams, lodash-es has 7, they share 4
        // Jaccard = 4 / 7 ≈ 0.57
        assert!(
            similarity > 0.5 && similarity < 0.6,
            "Expected ~0.57, got {similarity}"
        );

        // Identical entries should have similarity 1.0
        let same_similarity = ComponentIndex::trigram_similarity(&entry_a, &entry_a);
        assert!((same_similarity - 1.0).abs() < f64::EPSILON);

        // Completely different entries should have low similarity
        let entry_c = NormalizedEntry {
            normalized_purl: None,
            normalized_name: "react".to_string(),
            name_length: 5,
            ecosystem: None,
            prefix: "rea".to_string(),
            trigrams: vec!["rea".to_string(), "eac".to_string(), "act".to_string()],
            qualified_names: Vec::new(),
        };

        let diff_similarity = ComponentIndex::trigram_similarity(&entry_a, &entry_c);
        assert!(
            diff_similarity < 0.1,
            "Expected low similarity, got {diff_similarity}"
        );
    }

    #[test]
    fn test_trigram_index_find_similar_suffix() {
        // Test that trigram indexing can find packages with different prefixes but similar content
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());

        // These packages share trigrams in the middle/end
        let comp1 = make_component("react-dom", Some("pkg:npm/react-dom@18.0.0"));
        let comp2 = make_component("preact-dom", Some("pkg:npm/preact-dom@10.0.0")); // shares "act", "-do", "dom"
        let comp3 = make_component("angular", Some("pkg:npm/angular@15.0.0")); // completely different

        sbom.add_component(comp1.clone());
        sbom.add_component(comp2);
        sbom.add_component(comp3);

        let index = ComponentIndex::build(&sbom);

        // Find ID for react-dom
        let react_id = sbom
            .components
            .keys()
            .find(|id| {
                sbom.components
                    .get(*id)
                    .map(|c| c.name == "react-dom")
                    .unwrap_or(false)
            })
            .unwrap();

        let entry = index.get_entry(react_id).unwrap();

        // Should find preact-dom via trigram matching even though prefix differs
        let candidates = index.find_candidates(react_id, entry, 10, 5);

        let preact_found = candidates.iter().any(|id| {
            index
                .get_entry(id)
                .map(|e| e.normalized_name.contains("preact"))
                .unwrap_or(false)
        });

        assert!(preact_found, "Should find preact-dom via trigram matching");
    }

    /// `max_candidates` is a TOTAL per-source budget: LSH and cross-ecosystem
    /// may only top up what the index candidates left, never stack their own
    /// quotas on top of a full index list (which previously produced up to
    /// 1.75x the configured budget and flooded downstream scoring).
    #[test]
    fn test_batch_generator_enforces_total_candidate_budget() {
        let mut sbom = NormalizedSbom::new(DocumentMetadata::default());
        // 80 similarly named components: both the index and LSH will each
        // find far more than the budget on their own.
        for i in 0..80 {
            let name = format!("libfoo-{i:03}");
            let purl = format!("pkg:npm/{name}@1.0.0");
            sbom.add_component(make_component(&name, Some(&purl)));
        }

        let max_candidates = 20;
        let generator = BatchCandidateGenerator::build(
            &sbom,
            BatchCandidateConfig {
                max_candidates,
                max_length_diff: 10,
                lsh_threshold: 1, // force the LSH index on
                enable_cross_ecosystem: true,
            },
        );

        // Source from a different SBOM, similar to every indexed component.
        let source = make_component("libfoo-100", Some("pkg:npm/libfoo-100@1.0.0"));
        let result = generator.find_candidates(&source.canonical_id, &source);

        let total = result.index_candidates.len()
            + result.lsh_candidates.len()
            + result.cross_ecosystem_candidates.len();
        assert!(
            total <= max_candidates,
            "candidate strategies must share one budget: got {} (index {} + lsh {} + cross-eco {}) > {}",
            total,
            result.index_candidates.len(),
            result.lsh_candidates.len(),
            result.cross_ecosystem_candidates.len(),
            max_candidates
        );
        assert!(result.total_unique <= max_candidates);
        // The index alone can fill the budget here, so it should have.
        assert_eq!(result.index_candidates.len(), max_candidates);
    }

    /// The engine-level and generator-level defaults must stay in lockstep:
    /// a standalone `BatchCandidateGenerator` user should get the same
    /// per-source budget the diff engine uses, and the value itself (50, the
    /// budget the sub-lsh_threshold path always used) is what keeps candidate
    /// volume flat across the size gate.
    #[test]
    fn test_default_candidate_budgets_agree() {
        let generator_default = BatchCandidateConfig::default().max_candidates;
        let engine_default = crate::diff::LargeSbomConfig::default().max_candidates;
        assert_eq!(generator_default, engine_default);
        assert_eq!(engine_default, 50);
    }
}
