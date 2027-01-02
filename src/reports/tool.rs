//! Which version of the tool wrote a JSON document.
//!
//! The layout of the documents follows the version of the crate (README,
//! "JSON output contract"), so each of them names it.

use serde::Serialize;

/// The `tool` of a JSON document.
#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct Tool {
    name: &'static str,
    version: &'static str,
}

impl Tool {
    /// The running tool, in its version.
    pub(crate) const THIS: Self = Self {
        name: "sbom-tools",
        version: env!("CARGO_PKG_VERSION"),
    };
}

/// A document with `tool` in front of its own keys.
#[cfg(any(feature = "tui", feature = "cli-headless"))]
#[derive(Serialize)]
struct WithTool<'a, T> {
    tool: Tool,
    #[serde(flatten)]
    document: &'a T,
}

/// The JSON of `document`, which is an object, with the `tool` that wrote it.
///
/// For the results that are library types too: what they hold is not the
/// place to say which program printed them.
#[cfg(any(feature = "tui", feature = "cli-headless"))]
pub(crate) fn to_json_with_tool<T: Serialize>(document: &T) -> serde_json::Result<String> {
    serde_json::to_string_pretty(&WithTool {
        tool: Tool::THIS,
        document,
    })
}

#[cfg(all(test, any(feature = "tui", feature = "cli-headless")))]
mod tests {
    use super::*;

    #[test]
    fn the_tool_comes_first_and_the_rest_is_as_before() {
        #[derive(Serialize)]
        struct Document {
            b: u8,
            a: Vec<u8>,
            #[serde(skip_serializing_if = "Option::is_none")]
            c: Option<u8>,
        }
        let document = Document {
            b: 1,
            a: vec![2],
            c: None,
        };
        let version = env!("CARGO_PKG_VERSION");
        let rest = serde_json::to_string_pretty(&document).expect("JSON");
        let expected = format!(
            "{{\n  \"tool\": {{\n    \"name\": \"sbom-tools\",\n    \"version\": \
             \"{version}\"\n  }},{}",
            rest.trim_start_matches('{')
        );
        assert_eq!(to_json_with_tool(&document).expect("JSON"), expected);
    }
}
