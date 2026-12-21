//! A dependency graph change as the reports that list rows show it.
//!
//! `diff --graph-diff` finds the changes; the Markdown, CSV, HTML, table and
//! SARIF reports each list them. They take a change apart here, so that they
//! say the same about it.

use crate::diff::{DependencyChangeType, DependencyGraphChange};

/// One graph change, taken apart for a row of a report.
pub(super) struct GraphChangeRow<'a> {
    /// `critical`, `high`, `medium` or `low`.
    pub impact: &'static str,
    /// The kind of change: `Added`, `Removed`, `Rel Changed`, `Reparented`
    /// or `Depth`.
    pub kind: &'static str,
    /// The component whose dependencies changed; for a new parent or a new
    /// depth, the component that moved.
    pub component: &'a str,
    /// The dependency that was added or removed, or whose relationship
    /// changed.
    pub dependency: Option<&'a str>,
    /// What there was before: the relationship, the parent or the depth.
    pub from: Option<String>,
    /// What there is now.
    pub to: Option<String>,
}

impl<'a> GraphChangeRow<'a> {
    pub(super) fn of(change: &'a DependencyGraphChange) -> Self {
        let (kind, dependency, from, to) = match &change.change {
            DependencyChangeType::DependencyAdded {
                dependency_name, ..
            } => ("Added", Some(dependency_name.as_str()), None, None),
            DependencyChangeType::DependencyRemoved {
                dependency_name, ..
            } => ("Removed", Some(dependency_name.as_str()), None, None),
            DependencyChangeType::RelationshipChanged {
                dependency_name,
                old_relationship,
                new_relationship,
                old_scope,
                new_scope,
                ..
            } => {
                // The scope is part of the relationship when it is what
                // changed: `dependsOn → dependsOn` says nothing.
                let with_scope = |relationship: &str, scope: &Option<String>| match scope {
                    Some(scope) if old_scope != new_scope => format!("{relationship} ({scope})"),
                    _ => relationship.to_string(),
                };
                (
                    "Rel Changed",
                    Some(dependency_name.as_str()),
                    Some(with_scope(old_relationship, old_scope)),
                    Some(with_scope(new_relationship, new_scope)),
                )
            }
            DependencyChangeType::Reparented {
                old_parent_name,
                new_parent_name,
                ..
            } => (
                "Reparented",
                None,
                Some(old_parent_name.clone()),
                Some(new_parent_name.clone()),
            ),
            DependencyChangeType::DepthChanged {
                old_depth,
                new_depth,
            } => (
                "Depth",
                None,
                Some(depth(*old_depth)),
                Some(depth(*new_depth)),
            ),
        };
        Self {
            impact: change.impact.as_str(),
            kind,
            component: &change.component_name,
            dependency,
            from,
            to,
        }
    }

    /// What changed, in a few words: `+ lodash`, `- lodash`,
    /// `lodash: dependsOn → devDependsOn`, `old parent → new parent`,
    /// `3 → 2`.
    pub(super) fn details(&self) -> String {
        let moved = || {
            format!(
                "{} → {}",
                self.from.as_deref().unwrap_or_default(),
                self.to.as_deref().unwrap_or_default()
            )
        };
        match (self.kind, self.dependency) {
            ("Added", Some(dependency)) => format!("+ {dependency}"),
            ("Removed", Some(dependency)) => format!("- {dependency}"),
            (_, Some(dependency)) => format!("{dependency}: {}", moved()),
            (_, None) => moved(),
        }
    }
}

/// A depth as a report shows it: a component no root reaches has none.
fn depth(depth: u32) -> String {
    if depth == u32::MAX {
        "unreachable".to_string()
    } else {
        depth.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::GraphChangeImpact;
    use crate::model::CanonicalId;

    fn id(name: &str) -> CanonicalId {
        CanonicalId::from_purl(&format!("pkg:npm/{name}@1.0.0"))
    }

    fn row_of(change: DependencyChangeType) -> (String, Option<String>, Option<String>, String) {
        let change = DependencyGraphChange {
            component_id: id("app"),
            component_name: "app".to_string(),
            change,
            impact: GraphChangeImpact::High,
        };
        let row = GraphChangeRow::of(&change);
        assert_eq!((row.impact, row.component), ("high", "app"));
        (
            row.kind.to_string(),
            row.from.clone(),
            row.to.clone(),
            row.details(),
        )
    }

    #[test]
    fn each_kind_of_change_has_its_words() {
        let dependency = || (id("lodash"), "lodash".to_string());

        let (dependency_id, dependency_name) = dependency();
        let (kind, from, to, details) = row_of(DependencyChangeType::DependencyAdded {
            dependency_id,
            dependency_name,
        });
        assert_eq!((kind.as_str(), from, to), ("Added", None, None));
        assert_eq!(details, "+ lodash");

        let (dependency_id, dependency_name) = dependency();
        let (kind, _, _, details) = row_of(DependencyChangeType::DependencyRemoved {
            dependency_id,
            dependency_name,
        });
        assert_eq!((kind.as_str(), details.as_str()), ("Removed", "- lodash"));

        let (kind, from, to, details) = row_of(DependencyChangeType::Reparented {
            dependency_id: id("app"),
            dependency_name: "app".to_string(),
            old_parent_id: id("a"),
            old_parent_name: "a".to_string(),
            new_parent_id: id("b"),
            new_parent_name: "b".to_string(),
        });
        assert_eq!(kind, "Reparented");
        assert_eq!((from.as_deref(), to.as_deref()), (Some("a"), Some("b")));
        assert_eq!(details, "a → b");

        let (kind, _, _, details) = row_of(DependencyChangeType::DepthChanged {
            old_depth: 2,
            new_depth: u32::MAX,
        });
        assert_eq!(
            (kind.as_str(), details.as_str()),
            ("Depth", "2 → unreachable")
        );
    }

    /// A relationship that kept its name and changed its scope shows the
    /// scope; one that changed its name does not need it.
    #[test]
    fn a_change_of_scope_alone_is_shown() {
        let relationship = |new: &str, old_scope: Option<&str>, new_scope: Option<&str>| {
            row_of(DependencyChangeType::RelationshipChanged {
                dependency_id: id("lodash"),
                dependency_name: "lodash".to_string(),
                old_relationship: "dependsOn".to_string(),
                new_relationship: new.to_string(),
                old_scope: old_scope.map(str::to_string),
                new_scope: new_scope.map(str::to_string),
            })
            .3
        };
        assert_eq!(
            relationship("devDependsOn", None, None),
            "lodash: dependsOn → devDependsOn"
        );
        assert_eq!(
            relationship("devDependsOn", Some("required"), Some("required")),
            "lodash: dependsOn → devDependsOn"
        );
        assert_eq!(
            relationship("dependsOn", Some("required"), Some("optional")),
            "lodash: dependsOn (required) → dependsOn (optional)"
        );
        assert_eq!(
            relationship("dependsOn", None, Some("optional")),
            "lodash: dependsOn → dependsOn (optional)"
        );
    }
}
