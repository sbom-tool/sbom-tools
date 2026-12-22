//! One name in all its spellings.

/// `name` without its case, its `-` and `_`, and the space around it.
///
/// CycloneDX writes `depends-on`, SPDX 2 `DEPENDS_ON` and SPDX 3 `dependsOn`:
/// the three have one key. Two names are the same when their keys are.
pub(crate) fn name_key(name: &str) -> String {
    name.trim()
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::name_key;

    #[test]
    fn every_spelling_of_a_name_has_one_key() {
        for name in [
            "depends-on",
            "DependsOn",
            "dependsOn",
            "DEPENDS_ON",
            " dependson ",
        ] {
            assert_eq!(name_key(name), "dependson", "{name}");
        }
        assert_ne!(name_key("depends-on"), name_key("dev-depends-on"));
        assert_eq!(name_key(" -_ "), "");
    }
}
