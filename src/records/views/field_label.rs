use crate::desktop::widgets::symbol::{Icon, Symbol};
use dioxus::prelude::*;

#[component]
pub(super) fn FieldLabel(icon: Icon, text: String) -> Element {
    rsx! {
        dt { class: "field-label", aria_label: "{text}",
            Symbol { icon }
        }
    }
}
