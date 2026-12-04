//! Folder navigation and transactional hierarchy changes; no UI dependencies.

use crate::{
    desktop::workspace::Unlocked,
    records::folder::{self, Folder},
    vault::Vault,
};
use std::collections::BTreeSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
pub(crate) struct Directories {
    pub selected: Option<String>,
    pub collapsed: BTreeSet<String>,
    pub draft: Option<DirectoryDraft>,
    pub confirm_delete: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct DirectoryDraft {
    pub id: Option<String>,
    pub name: String,
    pub parent_id: Option<String>,
}

impl Directories {
    pub fn reveal(&mut self, vault: &Vault) {
        if let Some(id) = &self.selected {
            for folder in folder::Hierarchy::new(vault.folders()).lineage(id) {
                self.collapsed.remove(&folder.id);
            }
        }
    }

    pub fn toggle(&mut self, id: String) {
        if !self.collapsed.remove(&id) {
            self.collapsed.insert(id);
        }
    }

    /// Collapse every folder at every depth; the selection is kept.
    pub fn collapse_all(&mut self, vault: &Vault) {
        self.collapsed = vault
            .folders()
            .iter()
            .map(|folder| folder.id.clone())
            .collect();
    }

    pub fn expand_all(&mut self) {
        self.collapsed.clear();
    }

    /// Whether collapse-all and expand-all would change anything.
    pub fn fold_actions(&self, vault: &Vault) -> (bool, bool) {
        let folders = vault.folders();
        let can_collapse = folders
            .iter()
            .any(|folder| !self.collapsed.contains(&folder.id));
        let can_expand = folders
            .iter()
            .any(|folder| self.collapsed.contains(&folder.id));
        (can_collapse, can_expand)
    }

    fn finish_save(&mut self, vault: &Vault, id: String) {
        self.draft = None;
        self.selected = Some(id);
        self.confirm_delete = false;
        self.reveal(vault);
    }

    fn finish_delete(&mut self, vault: &Vault, parent: Option<String>) {
        self.selected = parent;
        self.confirm_delete = false;
        let mut collapsed = std::mem::take(&mut self.collapsed);
        for folder in vault.folders() {
            if collapsed.is_empty() {
                break;
            }
            if let Some(id) = collapsed.take(&folder.id) {
                self.collapsed.insert(id);
            }
        }
        self.reveal(vault);
    }
}

impl Unlocked {
    pub(crate) fn save_directory(&mut self) -> Result<(), String> {
        let Some(draft) = &self.directories.draft else {
            return Ok(());
        };
        let id = draft.id.clone().unwrap_or_else(crate::records::id::new);
        let folder = Folder {
            id: id.clone(),
            name: draft.name.trim().to_owned(),
            parent_id: draft.parent_id.clone(),
        };
        self.request_vault_result(
            move |vault| vault.save_folder(folder),
            move |workspace, result| match result {
                Ok(()) => {
                    workspace.directories.finish_save(&workspace.vault, id);
                    workspace.sync.saved();
                    workspace.search.clear();
                    workspace.error = None;
                }
                Err(error) => workspace.error = Some(format!("Could not save folder: {error}")),
            },
        )
    }

    /// Removing a subtree preserves its records by moving them to its parent.
    pub(crate) fn delete_directory(&mut self) -> Result<(), String> {
        let Some(selected) = self
            .directories
            .selected
            .as_deref()
            .and_then(|id| self.vault.folders().iter().find(|folder| folder.id == id))
        else {
            return Ok(());
        };
        let id = selected.id.clone();
        let parent = selected.parent_id.clone();
        self.request_vault_result(
            move |vault| vault.delete_folder(&id),
            move |workspace, result| match result {
                Ok(()) => {
                    workspace
                        .directories
                        .finish_delete(&workspace.vault, parent);
                    workspace.sync.saved();
                    workspace.error = None;
                }
                Err(error) => workspace.error = Some(format!("Could not delete folder: {error}")),
            },
        )
    }

    pub(crate) fn select_directory(&mut self, id: Option<String>) {
        if !self.can_start_draft() {
            return;
        }

        self.page = crate::desktop::workspace::Page::Vault;
        self.selected = None;
        self.show_password = false;
        self.confirm_delete = false;
        self.directories.selected = id;
        self.directories.confirm_delete = false;
        self.directories.reveal(&self.vault);
        self.error = None;
    }

    pub(crate) fn start_directory(&mut self) {
        if !self.editor_is_clear() {
            return;
        }

        self.page = crate::desktop::workspace::Page::Vault;
        self.selected = None;
        self.show_password = false;
        self.directories.draft = Some(DirectoryDraft {
            id: None,
            name: String::new(),
            parent_id: self.directories.selected.clone(),
        });
        self.directories.confirm_delete = false;
        self.error = None;
    }

    pub(crate) fn edit_directory(&mut self) {
        if !self.editor_is_clear() {
            return;
        }

        if let Some(folder) = self
            .directories
            .selected
            .as_deref()
            .and_then(|id| self.vault.folders().iter().find(|folder| folder.id == id))
        {
            self.directories.draft = Some(DirectoryDraft {
                id: Some(folder.id.clone()),
                name: folder.name.clone(),
                parent_id: folder.parent_id.clone(),
            });
            self.directories.confirm_delete = false;
            self.error = None;
        }
    }
}

#[cfg(test)]
#[path = "tests/directories.rs"]
mod tests;
