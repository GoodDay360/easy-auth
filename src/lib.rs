//! Easy Auth: PIN accounts for offline-mode servers.
//!
//! A player the server did not authenticate is put in spectator mode, held at the spot they
//! joined, and shown a vanilla dialog titled **Secure Account Connection**. A new player
//! creates a PIN; a returning one enters it. The PIN is stored as a salted, iterated hash in
//! the world's data folder. A successful login is remembered for the player's IP for 30
//! minutes, and `/reset_pin` changes it after checking the current one.
//!
//! Server-side only. The forms are vanilla 26.3 dialogs contributed as data-pack JSON, so a
//! plain vanilla client sees everything; the mod never registers items, blocks or assets.
//!
//! The whole flow lives in [`auth`]; this file only wires hooks. No host call is made while the
//! auth state's mutex is held: a host call can fire one of these hooks again, and a wasm mutex
//! taken twice panics and stops the mod.

use mod_api::{
    Command, CustomClickActionEvent, DataPackFilesEvent, EntityTravelToDimensionEvent, Flow,
    Hooks, PlayerLoggedInEvent, PlayerLoggedOutEvent, PlayerMoveEvent, RegisterCommandsEvent,
    RunModCommandEvent, ServerHost, ServerStartedEvent, ServerStoppingEvent, ServerTickEvent,
    ServerTickPhase, Text,
};

mod auth;

/// The mod's id, also the namespace of its dialogs and custom actions.
pub const MOD_ID: &str = "easy_auth";

/// The mod's hooks. All state is in `auth::STATE`.
#[derive(Default)]
struct Mod;

#[mod_api::horizon_mod]
impl Hooks for Mod {
    /// `/reset_pin` and `/logout` are available to every player.
    fn register_commands(&self, _host: &mut dyn ServerHost, event: &mut RegisterCommandsEvent<'_>) {
        event.commands.push(Command::new("reset_pin"));
        event.commands.push(Command::new("logout"));
    }

    fn run_mod_command(
        &self,
        host: &mut dyn ServerHost,
        event: &mut RunModCommandEvent<'_>,
    ) -> Flow {
        let Some(command) = event.command.literals.first().map(String::as_str) else {
            return Flow::Continue;
        };
        let usage = match command {
            "reset_pin" => "Usage: /reset_pin",
            "logout" => "Usage: /logout",
            _ => return Flow::Continue,
        };
        if event.command.literals.len() != 1 || !event.command.arguments.is_empty() {
            let _ = host.commands().feedback(Text::literal(usage));
        } else if command == "reset_pin" {
            auth::reset_command(host, event.source);
        } else {
            auth::logout_command(host, event.source);
        }
        Flow::Cancel
    }

    /// The forms and error notices are plain dialog JSON, so a vanilla client renders them.
    fn data_pack_files(&self, _host: &mut dyn ServerHost, event: &mut DataPackFilesEvent<'_>) {
        event.files.extend(auth::dialog::files());
    }

    /// A player joined: a fresh IP session lets them straight in; otherwise hold them and ask.
    fn player_logged_in(&self, host: &mut dyn ServerHost, event: &mut PlayerLoggedInEvent<'_>) {
        auth::logged_in(host, event.player, event.name);
    }

    /// Keep the session alive and do not save a locked player as a spectator.
    fn player_logged_out(&self, host: &mut dyn ServerHost, event: &mut PlayerLoggedOutEvent<'_>) {
        auth::logged_out(host, event.player);
    }

    /// A dialog button: the registration, login, PIN-change or retry action.
    fn custom_click_action(
        &self,
        host: &mut dyn ServerHost,
        event: &mut CustomClickActionEvent<'_>,
    ) -> Flow {
        auth::clicked(host, event)
    }

    /// A locked player may not move or turn.
    fn player_move(&self, _host: &mut dyn ServerHost, event: &mut PlayerMoveEvent) -> Flow {
        auth::moved(event.player)
    }

    /// A locked player may not leave the level through a portal or a teleport.
    fn entity_travel_to_dimension(
        &self,
        _host: &mut dyn ServerHost,
        event: &mut EntityTravelToDimensionEvent<'_>,
    ) -> Flow {
        auth::traveling(event.entity.id())
    }

    /// The world opened: load its accounts and sessions.
    fn server_started(&self, host: &mut dyn ServerHost, _event: &mut ServerStartedEvent) {
        auth::started(host);
    }

    /// Per-tick work: the session clock, IP refreshes, the spectator anchor, retries, flushes.
    fn server_tick(&self, host: &mut dyn ServerHost, event: &mut ServerTickEvent<'_>) {
        let ServerTickPhase::ServerTickEnd {
            world_running: true,
        } = event.phase
        else {
            return;
        };
        auth::tick(host);
    }

    /// Before the last save: put locked players back in their own mode and write the state.
    fn server_stopping(&self, host: &mut dyn ServerHost, _event: &mut ServerStoppingEvent) {
        auth::stopping(host);
    }
}
