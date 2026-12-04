#![forbid(unsafe_code)]

pub mod explainer;
pub mod formatter;
pub mod telegram;
pub mod webhook;

pub use explainer::AiExplainer;
pub use formatter::{
    build_approval_keyboard, escape_html, format_approval_message, format_approval_outcome,
    format_escalated_message, format_healed_message,
};
pub use telegram::{CallbackQuery, CallbackVerdict, TelegramBot};
pub use webhook::WebhookDispatcher;
