use crate::desktop::i18n::Text;

use crate::{
    desktop::{
        context::{Session, edit_unlocked},
        session::Screen,
        widgets::{
            button::IconButton,
            symbol::{Icon, Symbol},
        },
    },
    records::{editor::replace_secret, views::folder_select::FolderSelect},
};
use dioxus::prelude::*;
use zeroize::Zeroizing;

#[component]
pub(crate) fn DirectoryEditor() -> Element {
    let language = crate::desktop::i18n::use_language();
    let state = use_context::<Session>();
    let screen = state.read();
    let Screen::Unlocked(workspace) = &*screen else {
        return rsx! {};
    };

    let Some(draft) = &workspace.directories.draft else {
        return rsx! {};
    };
    let saving = workspace.saving_draft();
    rsx! {
        form { class: "draft directory-editor stack", aria_busy: saving.to_string(),
            onsubmit: move |event| {
                event.prevent_default();
                edit_unlocked(state, |u| u.error = u.save_directory().err());
            },
            div { class: "form-heading",
                div { class: "form-icon", Symbol { icon: Icon::Folder } }
                div { p { class: "detail-kind", {language.text(Text::VaultOrganization)} }
                    h1 { if draft.id.is_none() { {language.text(Text::NewFolder)} } else { {language.text(Text::EditFolder2)} } }
                }
            }
            label { r#for: "directory-name", {language.text(Text::Name)} }
            input { id: "directory-name", required: true, autofocus: true, maxlength: "128", autocomplete: "off", disabled: saving,
                placeholder: language.text(Text::ForExampleWork), value: "{draft.name}",
                oninput: move |event| {
                    let name = Zeroizing::new(event.value());
                    edit_unlocked(state, |u| { if let Some(draft) = &mut u.directories.draft { replace_secret(&mut draft.name, &name); } });
                },
            }
            label { r#for: "directory-parent", {language.text(Text::Location)} }
            FolderSelect { id: "directory-parent", value: draft.parent_id.clone(), exclude: draft.id.clone(),
                onchange: move |parent| edit_unlocked(state, |u| { if let Some(draft) = &mut u.directories.draft { draft.parent_id = parent; } }),
            }
            div { class: "actions form-actions",
                IconButton { class: "primary", kind: "submit", icon: Icon::Save, label: language.text(Text::SaveFolder), disabled: saving }
                IconButton { icon: Icon::Close, label: language.text(Text::Cancel), disabled: saving, onclick: move |_| edit_unlocked(state, |u| { u.directories.draft = None; u.error = None; }) }
            }
        }
    }
}
