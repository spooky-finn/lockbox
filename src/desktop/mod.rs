//! Desktop shell, session coordination and reusable presentation.

pub mod browser;
pub(crate) mod context;
mod draft_save;
pub(crate) mod i18n;
pub mod icons;
pub mod links;
pub(crate) mod move_records;
#[cfg(target_os = "macos")]
mod native_quit;
pub(crate) mod profiles;
mod root;
pub(crate) mod runtime;
pub(crate) mod security;
pub(crate) mod session;
mod sync_review;
pub(crate) mod tabs;
pub(crate) mod time;
mod unlock_spell;
mod updates;
pub(crate) mod widgets;
pub mod window;
pub(crate) mod workspace;
pub(crate) mod workspace_view;

pub(crate) use draft_save::CommandReport;
pub use root::App;
pub(crate) use updates::RELEASES_PAGE;

#[cfg(test)]
#[path = "tests/workflow_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
#[path = "tests/view_support.rs"]
pub(crate) mod view_test_support;
