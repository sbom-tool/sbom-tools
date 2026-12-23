//! Shared utilities.

mod address;
mod hash;
mod named_value;
mod spelling;
pub mod time;
mod version;

pub(crate) use address::address_to_show;
pub use hash::content_hash;
pub use named_value::NamedValue;
pub(crate) use named_value::named_values;
pub(crate) use spelling::name_key;
pub use version::compare_versions;
