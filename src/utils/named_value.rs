//! Values that are written by name.

/// A value that people write by name: on the command line, in the config
/// file, and in the options of the C ABI.
///
/// The spellings are the ones the command line accepts. The command line
/// itself reads them through `clap`, which the library only has with the
/// `cli` feature; a library built without it reads the same names through
/// this trait. A test holds the two lists together for every type that has
/// both.
pub trait NamedValue: Clone + 'static {
    /// Every value, in the order `--help` lists them.
    const ALL: &'static [Self];

    /// The name of this value.
    fn name(&self) -> &'static str;

    /// The other spellings this value answers to.
    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }

    /// The value that `text` names, by its name or by an alias, in any
    /// case.
    fn from_name(text: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|value| {
                value.name().eq_ignore_ascii_case(text)
                    || value
                        .aliases()
                        .iter()
                        .any(|alias| alias.eq_ignore_ascii_case(text))
            })
            .cloned()
    }

    /// The name of every value, comma-separated, for an error message.
    fn valid_names() -> String {
        Self::ALL
            .iter()
            .map(Self::name)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Implement [`NamedValue`] for an enum of unit variants: each variant with
/// its name and then its aliases. A variant that is left out does not
/// compile.
macro_rules! named_values {
    ($type:ty { $($variant:ident => [$name:literal $(, $alias:literal)* $(,)?]),+ $(,)? }) => {
        impl $crate::utils::NamedValue for $type {
            const ALL: &'static [Self] = &[$(Self::$variant),+];

            fn name(&self) -> &'static str {
                match self {
                    $(Self::$variant => $name),+
                }
            }

            fn aliases(&self) -> &'static [&'static str] {
                match self {
                    $(Self::$variant => &[$($alias),*]),+
                }
            }
        }
    };
}
pub(crate) use named_values;

#[cfg(test)]
mod tests {
    use super::NamedValue;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fruit {
        Apple,
        BloodOrange,
    }

    named_values!(Fruit {
        Apple => ["apple"],
        BloodOrange => ["blood-orange", "blood_orange", "sanguine"],
    });

    #[test]
    fn a_value_is_read_by_its_name_or_an_alias_in_any_case() {
        assert_eq!(Fruit::from_name("apple"), Some(Fruit::Apple));
        assert_eq!(Fruit::from_name("APPLE"), Some(Fruit::Apple));
        assert_eq!(Fruit::from_name("blood-orange"), Some(Fruit::BloodOrange));
        assert_eq!(Fruit::from_name("Sanguine"), Some(Fruit::BloodOrange));
        assert_eq!(Fruit::from_name("pear"), None);
        assert_eq!(Fruit::from_name(""), None);
        // A name is the whole text, not a part of it.
        assert_eq!(Fruit::from_name("apple "), None);
        assert_eq!(Fruit::from_name("blood"), None);
    }

    /// The command line reads these types through clap's table; the config
    /// file, `FromStr` and the C ABI read them through this one. The two
    /// hold the same values, in the same order, under the same spellings.
    #[cfg(feature = "cli-headless")]
    #[test]
    fn the_command_line_and_the_library_agree_on_every_name() {
        fn check<T: NamedValue + clap::ValueEnum + std::fmt::Debug + PartialEq>() {
            assert_eq!(T::value_variants(), T::ALL, "the values, or their order");
            for value in T::ALL {
                let possible = value
                    .to_possible_value()
                    .unwrap_or_else(|| panic!("{value:?} is not a command-line value"));
                let on_the_command_line: Vec<&str> = possible.get_name_and_aliases().collect();
                let mut in_the_library = vec![value.name()];
                in_the_library.extend(value.aliases());
                assert_eq!(on_the_command_line, in_the_library, "{value:?}");
            }
        }

        check::<crate::quality::ScoringProfile>();
        check::<crate::quality::PqcMode>();
        check::<crate::quality::PqcProfile>();
        check::<crate::quality::CnsaCategory>();
        check::<crate::quality::StandardSelector>();
    }

    #[test]
    fn the_names_are_listed_without_the_aliases() {
        assert_eq!(Fruit::BloodOrange.name(), "blood-orange");
        assert_eq!(Fruit::valid_names(), "apple, blood-orange");
    }
}
