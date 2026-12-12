//! The vanilla dialogs the mod shows, pushed as data-pack JSON.
//!
//! The server-side API can open a dialog by registry id (`PlayerRef::show_dialog_id`), so the
//! forms are plain `dialog/easy_auth:*.json` files contributed from `data_pack_files`. Vanilla
//! 26.3 clients understand them with nothing installed.
//!
//! Every button is a `dynamic/custom` action: the client sends the values of the form's inputs
//! back in the custom click action's payload, keyed by each input's `key`. `after_action` is
//! `close`: the clicked dialog closes at once, and the server's next dialog (a form again after
//! an error, or none after success) opens after it. `wait_for_response` was tried first, but a
//! click the server did not answer left the client on its "Waiting for Server" overlay.
//!
//! A locked player's dialogs cannot be closed with Escape: they must answer. A player who ran
//! `/reset_pin` is already playing, so the reset form and its error notices have a `_free`
//! variant that Escape does close.

use crate::MOD_ID;

/// The one title every auth dialog carries, as asked.
pub const TITLE: &str = "Secure Account Connection";

/// The registration form shown to a held player.
pub const REGISTER: &str = "easy_auth:register";
/// The same form for a player who is already playing (`/reset_pin` with no account).
pub const REGISTER_FREE: &str = "easy_auth:register_free";
/// The login form.
pub const LOGIN: &str = "easy_auth:login";
/// The `/reset_pin` form.
pub const RESET: &str = "easy_auth:reset";

/// The custom action id every form's button sends. The free registration form uses the same one.
pub const REGISTER_ACTION: &str = "easy_auth:register";
pub const LOGIN_ACTION: &str = "easy_auth:login";
pub const RESET_ACTION: &str = "easy_auth:reset";

/// The error notices' button: show the form the server is still waiting for.
pub const RETRY: &str = "easy_auth:retry";
/// The `/reset_pin` form's second button: close it without changing anything.
pub const CANCEL: &str = "easy_auth:cancel";
/// The register and login forms' escape hatch: leave the server instead of being stuck.
pub const DISCONNECT: &str = "easy_auth:disconnect";

pub const ERR_MISMATCH: &str = "easy_auth:error_mismatch";
pub const ERR_MISMATCH_FREE: &str = "easy_auth:error_mismatch_free";
pub const ERR_INVALID: &str = "easy_auth:error_invalid";
pub const ERR_INVALID_FREE: &str = "easy_auth:error_invalid_free";
pub const ERR_WRONG: &str = "easy_auth:error_wrong";
pub const ERR_WRONG_FREE: &str = "easy_auth:error_wrong_free";
pub const ERR_WRONG_CURRENT: &str = "easy_auth:error_wrong_current";
pub const ERR_WRONG_CURRENT_FREE: &str = "easy_auth:error_wrong_current_free";
pub const ERR_LOCKED: &str = "easy_auth:error_locked";
pub const ERR_LOCKED_FREE: &str = "easy_auth:error_locked_free";
pub const ERR_STORAGE: &str = "easy_auth:error_storage";
pub const ERR_STORAGE_FREE: &str = "easy_auth:error_storage_free";
pub const ERR_ALREADY: &str = "easy_auth:error_already";
pub const ERR_ALREADY_FREE: &str = "easy_auth:error_already_free";

const BODY_MISMATCH: &str = "The two PINs do not match.";
const BODY_INVALID: &str = "The PIN must be 6 to 16 characters, using only ASCII characters.";
const BODY_WRONG: &str = "That PIN is incorrect.";
const BODY_WRONG_CURRENT: &str = "The current PIN is incorrect.";
const BODY_LOCKED: &str = "Too many attempts. Try again in a minute.";
const BODY_STORAGE: &str = "Account storage is unavailable. Try again, or contact an administrator.";
const BODY_ALREADY: &str = "This account is already registered. Enter its PIN.";

/// Every error dialog, as `(held, free, body)`: the held one can't be escaped, the free one can.
const ERRORS: &[(&str, &str, &str)] = &[
    (ERR_MISMATCH, ERR_MISMATCH_FREE, BODY_MISMATCH),
    (ERR_INVALID, ERR_INVALID_FREE, BODY_INVALID),
    (ERR_WRONG, ERR_WRONG_FREE, BODY_WRONG),
    (ERR_WRONG_CURRENT, ERR_WRONG_CURRENT_FREE, BODY_WRONG_CURRENT),
    (ERR_LOCKED, ERR_LOCKED_FREE, BODY_LOCKED),
    (ERR_STORAGE, ERR_STORAGE_FREE, BODY_STORAGE),
    (ERR_ALREADY, ERR_ALREADY_FREE, BODY_ALREADY),
];

/// The same error for a player who is free to close it instead of being held.
pub fn free(base: &'static str) -> &'static str {
    ERRORS
        .iter()
        .find(|(held, _, _)| *held == base)
        .map_or(ERR_STORAGE_FREE, |(_, free, _)| *free)
}

/// Every dialog file this mod contributes: `(path, bytes)` as `data_pack_files` wants them.
pub fn files() -> Vec<(String, Vec<u8>)> {
    let mut dialogs = vec![
        (
            REGISTER,
            form(
                "Create a PIN to secure your account. Use 6 to 16 ASCII characters.",
                &[("Register", REGISTER_ACTION), ("Disconnect", DISCONNECT)],
                &[
                    input("new_pin", "Create new PIN"),
                    input("confirm_pin", "Confirm new PIN"),
                ],
                false,
                1,
            ),
        ),
        (
            REGISTER_FREE,
            form(
                "Choose a PIN for your account. Use 6 to 16 ASCII characters.",
                &[("Register", REGISTER_ACTION)],
                &[
                    input("new_pin", "Create new PIN"),
                    input("confirm_pin", "Confirm new PIN"),
                ],
                true,
                1,
            ),
        ),
        (
            LOGIN,
            form(
                "Enter your PIN to continue.",
                &[("Login", LOGIN_ACTION), ("Disconnect", DISCONNECT)],
                &[input("pin", "PIN")],
                false,
                1,
            ),
        ),
        (
            RESET,
            form(
                "Enter your current PIN, then choose a new one.",
                &[("Cancel", CANCEL), ("Change PIN", RESET_ACTION)],
                &[
                    input("current_pin", "Current PIN"),
                    input("new_pin", "Create new PIN"),
                    input("confirm_pin", "Confirm new PIN"),
                ],
                true,
                2,
            ),
        ),
    ];
    for (held, free, body) in ERRORS {
        dialogs.push((held, error(body, false)));
        dialogs.push((free, error(body, true)));
    }
    dialogs
        .into_iter()
        .map(|(id, json)| (format!("dialog/{id}"), json.into_bytes()))
        .collect()
}

fn input(key: &str, label: &str) -> String {
    format!(
        r#"{{ "type": "minecraft:text", "key": "{key}", "label": "{label}", "width": 220, "max_length": 16 }}"#
    )
}

fn button(label: &str, action_id: &str) -> String {
    format!(
        r#"{{ "label": "{label}", "action": {{ "type": "dynamic/custom", "id": "{MOD_ID}:{action}" }} }}"#,
        action = action_id
            .split_once(':')
            .map_or(action_id, |(_, tail)| tail),
    )
}

/// `columns` is the row width: 1 puts each button on its own row (top to bottom), 2 puts the
/// two side by side (left to right).
fn form(
    body: &str,
    buttons: &[(&str, &str)],
    inputs: &[String],
    can_close: bool,
    columns: usize,
) -> String {
    let actions: Vec<String> = buttons
        .iter()
        .map(|(label, action)| button(label, action))
        .collect();
    let columns = columns.clamp(1, 2);
    format!(
        r#"{{
  "type": "minecraft:multi_action",
  "title": "{TITLE}",
  "body": {{ "type": "minecraft:plain_message", "contents": "{body}" }},
  "inputs": [{}],
  "can_close_with_escape": {can_close},
  "pause": false,
  "after_action": "close",
  "actions": [
    {}
  ],
  "columns": {columns}
}}"#,
        inputs.join(", "),
        actions.join(",\n    "),
    )
}

fn error(body: &str, can_close: bool) -> String {
    format!(
        r#"{{
  "type": "minecraft:notice",
  "title": "{TITLE}",
  "body": {{ "type": "minecraft:plain_message", "contents": "{body}" }},
  "can_close_with_escape": {can_close},
  "pause": false,
  "after_action": "close",
  "action": {{
    "label": "Try again",
    "action": {{ "type": "dynamic/custom", "id": "{RETRY}" }}
  }}
}}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dialog_is_a_pack_file_under_the_mod_namespace() {
        for (path, bytes) in files() {
            assert!(path.starts_with("dialog/easy_auth:"), "{path}");
            assert!(!path.ends_with(".json"), "{path}");
            let json = String::from_utf8(bytes).expect("UTF-8");
            assert!(json.starts_with('{'), "{path}: {json}");
            assert!(json.ends_with('}'), "{path}: {json}");
            assert!(!json.contains("{{"), "{path}: unformatted brace");
            assert!(balanced(&json), "{path}: unbalanced JSON: {json}");
            assert!(json.contains(TITLE), "{path}");
            // A waiting dialog with no response is the client's "Waiting for Server" trap.
            assert!(
                json.contains("\"after_action\": \"close\""),
                "{path}: must close on click"
            );
        }
    }

    #[test]
    fn forms_carry_their_inputs_and_action_ids() {
        let register = {
            let files = files();
            let (_, bytes) = files
                .iter()
                .find(|(path, _)| path.ends_with(":register"))
                .expect("register");
            String::from_utf8(bytes.clone()).unwrap()
        };
        assert!(register.contains("\"key\": \"new_pin\""));
        assert!(register.contains("\"key\": \"confirm_pin\""));
        assert!(register.contains(REGISTER_ACTION));
        assert!(register.contains(DISCONNECT));
        assert!(register.contains("\"columns\": 1"));
        assert!(
            register.find(REGISTER_ACTION) < register.find(DISCONNECT),
            "Register must be above Disconnect"
        );
        assert!(register.contains("\"can_close_with_escape\": false"));

        let login = {
            let files = files();
            let (_, bytes) = files
                .iter()
                .find(|(path, _)| path.ends_with(":login"))
                .expect("login");
            String::from_utf8(bytes.clone()).unwrap()
        };
        assert!(login.contains("\"key\": \"pin\""));
        assert!(login.contains(LOGIN_ACTION));
        assert!(login.contains(DISCONNECT));
        assert!(login.contains("\"columns\": 1"));
        assert!(
            login.find(LOGIN_ACTION) < login.find(DISCONNECT),
            "Login must be above Disconnect"
        );

        let reset = {
            let files = files();
            let (_, bytes) = files
                .iter()
                .find(|(path, _)| path.ends_with(":reset"))
                .expect("reset");
            String::from_utf8(bytes.clone()).unwrap()
        };
        assert!(reset.contains("\"key\": \"current_pin\""));
        assert!(reset.contains("\"key\": \"new_pin\""));
        assert!(reset.contains("\"key\": \"confirm_pin\""));
        assert!(reset.contains(RESET_ACTION));
        assert!(reset.contains(CANCEL));
        assert!(reset.contains("\"label\": \"Cancel\""));
        assert!(reset.contains("\"columns\": 2"));
        // Actions are laid out left to right: Cancel, then Change PIN.
        assert!(
            reset.find(CANCEL) < reset.find(RESET_ACTION),
            "Cancel must be the left button"
        );
        assert!(reset.contains("\"can_close_with_escape\": true"));
    }

    #[test]
    fn every_error_has_a_held_and_a_free_form() {
        let paths: Vec<String> = files().into_iter().map(|(path, _)| path).collect();
        for (held, free, _) in ERRORS {
            assert!(paths.contains(&format!("dialog/{held}")), "{held}");
            assert!(paths.contains(&format!("dialog/{free}")), "{free}");
            assert_eq!(super::free(held), *free);
        }
    }

    fn balanced(json: &str) -> bool {
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;
        for ch in json.chars() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else {
                match ch {
                    '"' => in_string = true,
                    '{' | '[' => depth += 1,
                    '}' | ']' => depth -= 1,
                    _ => {}
                }
                if depth < 0 {
                    return false;
                }
            }
        }
        depth == 0 && !in_string
    }
}
