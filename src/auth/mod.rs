//! The auth flow: who must register or log in, the PIN check, IP sessions, and `/reset_pin`.
//!
//! Every host call happens with no lock held: a host call can fire one of this mod's own hooks
//! (setting a game mode, teleporting), and a wasm mutex taken twice panics and stops the mod.
//! The state below is therefore read into values, the lock dropped, the game called, and the
//! lock taken again to record what happened.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex, MutexGuard};

use mod_api::{CommandSource, CustomClickActionEvent, Flow, GameMode, ServerHost, Tag, Text};

pub mod dialog;
mod pin;
mod sha256;
mod store;

/// How long an IP session stays usable after the player's last minute of play.
pub const SESSION_MINUTES: u64 = 30;

const TICKS_PER_SECOND: u64 = 20;
/// The session window in real milliseconds. Wall time, not server ticks: Horizon pauses an
/// empty server, and a session that stopped ageing during a pause would never expire.
const SESSION_MILLIS: u64 = SESSION_MINUTES * 60 * 1000;
/// How often an online player's session is refreshed.
const SESSION_REFRESH_TICKS: u64 = 30 * TICKS_PER_SECOND;
/// How often the state file is rewritten while there are only session changes.
const FLUSH_TICKS: u64 = 60 * TICKS_PER_SECOND;
/// Failed PIN entries before a short account lock.
const MAX_FAILURES: u32 = 5;
const LOCKOUT_TICKS: u64 = 60 * TICKS_PER_SECOND;
/// How long a held player may sit at the register/login (`/logout`) form before being dropped.
const AUTH_TIMEOUT_TICKS: u64 = 90 * TICKS_PER_SECOND;
/// One auth submission per half second, so a client cannot make the KDF a CPU denial of service.
const ACTION_COOLDOWN_TICKS: u64 = 10;
/// Failed-attempt records older than this are forgotten.
const ATTEMPT_KEEP_TICKS: u64 = 60 * 60 * TICKS_PER_SECOND;
/// How long to wait before retrying a dialog or a refused game-mode change.
const RETRY_TICKS: u64 = TICKS_PER_SECOND;
const MAX_DIALOG_RETRIES: u8 = 5;
/// How long to wait before retrying a failed state-file load.
const LOAD_RETRY_TICKS: u64 = 10 * TICKS_PER_SECOND;
/// Half a block of drift is allowed before a locked player is put back.
const ANCHOR_EPSILON_SQ: f64 = 0.25;

/// Which form the player is expected to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Register,
    Login,
    Reset,
}

impl Step {
    fn dialog(self) -> &'static str {
        match self {
            Self::Register => dialog::REGISTER,
            Self::Login => dialog::LOGIN,
            Self::Reset => dialog::RESET,
        }
    }
}

#[derive(Default)]
struct Attempts {
    failures: u32,
    lockout_until: u64,
    last: u64,
}

struct Online {
    /// The player entity id, for refusing a dimension change while locked.
    entity_id: u32,
    /// The form the server expects a click from, if any.
    step: Option<Step>,
    /// True until the player proves a PIN; they are a spectator and held at `anchor`.
    locked: bool,
    /// Where a locked player is teleported back to when their client moves them.
    anchor: Option<[f64; 3]>,
    /// The address the session is tied to (`"local"` for a connectionless owner).
    ip: String,
    /// The game mode to return to once authenticated.
    original_mode: GameMode,
    /// The last auth click, for the per-player cooldown.
    last_action: u64,
    /// The dialog failed to open and should be retried.
    dialog_pending: bool,
    dialog_retry_at: u64,
    dialog_retries: u8,
    /// Setting spectator was refused; try again next tick.
    lock_pending: bool,
    /// Restoring the player's own mode after login was refused; try again next tick.
    restore_pending: bool,
    /// When the current held form expires, in server ticks (0: no deadline).
    auth_deadline: u64,
    /// A disconnect was issued and is waiting for the server to poll it.
    disconnecting: bool,
}

impl Online {
    fn authenticated(entity_id: u32, ip: String, mode: GameMode) -> Self {
        Self {
            entity_id,
            step: None,
            locked: false,
            anchor: None,
            ip,
            original_mode: mode,
            last_action: 0,
            dialog_pending: false,
            dialog_retry_at: 0,
            dialog_retries: 0,
            lock_pending: false,
            restore_pending: false,
            auth_deadline: 0,
            disconnecting: false,
        }
    }

    fn locked(
        entity_id: u32,
        ip: String,
        original_mode: GameMode,
        anchor: Option<[f64; 3]>,
        step: Option<Step>,
        auth_deadline: u64,
    ) -> Self {
        Self {
            entity_id,
            step,
            locked: true,
            anchor,
            ip,
            original_mode,
            last_action: 0,
            dialog_pending: false,
            dialog_retry_at: 0,
            dialog_retries: 0,
            lock_pending: false,
            restore_pending: false,
            auth_deadline,
            disconnecting: false,
        }
    }
}

struct State {
    accounts: BTreeMap<u128, store::Account>,
    sessions: BTreeMap<u128, store::Session>,
    online: BTreeMap<u128, Online>,
    attempts: BTreeMap<u128, Attempts>,
    /// Non-paused server ticks since the world opened. Timers use it; sessions use wall time.
    clock: u64,
    /// The last wall-clock time read, in milliseconds, and whether the platform gave one.
    now_millis: u64,
    wall_ok: bool,
    next_salt: u64,
    loaded: bool,
    /// False when the file held records this version must not overwrite.
    writable: bool,
    dirty: bool,
    last_flush: u64,
    load_retry_at: u64,
    problem: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            accounts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            online: BTreeMap::new(),
            attempts: BTreeMap::new(),
            clock: 0,
            now_millis: 0,
            wall_ok: false,
            next_salt: 0,
            loaded: false,
            writable: false,
            dirty: false,
            last_flush: 0,
            load_retry_at: 0,
            problem: None,
        }
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

fn state() -> MutexGuard<'static, State> {
    STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Clone, Copy)]
struct LockedTick {
    uuid: u128,
    locked: bool,
    anchor: Option<[f64; 3]>,
    step: Option<Step>,
    dialog_pending: bool,
    dialog_retry_at: u64,
    dialog_retries: u8,
    lock_pending: bool,
    restore_pending: bool,
    original_mode: GameMode,
    auth_deadline: u64,
    disconnecting: bool,
}

enum Decision {
    None,
    Show(Step),
    Restore(GameMode),
    Storage,
}

// ---------------------------------------------------------------------------------------------
// Hook entry points
// ---------------------------------------------------------------------------------------------

/// `server_started`: load this world's state before anyone can join.
pub fn started(host: &mut dyn ServerHost) {
    {
        let mut st = state();
        st.accounts.clear();
        st.sessions.clear();
        st.online.clear();
        st.attempts.clear();
        st.clock = 0;
        st.now_millis = 0;
        st.wall_ok = false;
        st.next_salt = 0;
        st.loaded = false;
        st.writable = false;
        st.dirty = false;
        st.last_flush = 0;
        st.load_retry_at = 0;
        st.problem = None;
    }
    load(host);
}

/// `server_stopping`: put locked players back in their own game mode before the final save,
/// then write sessions and accounts.
pub fn stopping(host: &mut dyn ServerHost) {
    let locked: Vec<(u128, GameMode)> = {
        let st = state();
        st.online
            .iter()
            .filter(|(_, online)| online.locked || online.restore_pending)
            .map(|(uuid, online)| (*uuid, online.original_mode))
            .collect()
    };
    for (uuid, mode) in locked {
        let _ = restore_mode(host, uuid, mode);
    }
    let _ = flush(host);
}

/// `player_logged_in`: decide between a cached session, the login form, the registration form
/// or the storage error, then hold them as a spectator until they answer.
pub fn logged_in(host: &mut dyn ServerHost, uuid: u128, name: &str) {
    let Some(player) = host.player(uuid) else {
        return;
    };
    if player.is_fake(host).unwrap_or(false) {
        return;
    }
    if !state().loaded {
        load(host);
    }

    // A profile property is only present when the server authenticated the player (online mode,
    // or a proxy forwarding the signed profile). An offline-mode server has none, so everyone
    // there registers; there is no trustworthy way to tell a real account apart otherwise.
    let premium = player
        .profile(host)
        .is_some_and(|profile| profile.properties.iter().any(|property| property.name == "textures"));
    let mut ip = player.address(host).unwrap_or_default();
    if ip.is_empty() {
        ip = "local".to_owned();
    }
    let mode = player.game_mode(host).unwrap_or(GameMode::Survival);
    // Vanilla keeps the mode a player had before the current one. If a previous run left them
    // in spectator after a failed restore, this is the mode to give back.
    let previous = player.previous_game_mode(host).flatten();
    let anchor = player.entity().position(host);
    let entity_id = player.entity().id();
    let name = clean_name(name);
    let now = current_ms(host);

    let decision = {
        let mut st = state();
        let deadline = st.clock.saturating_add(AUTH_TIMEOUT_TICKS);
        if premium {
            st.online
                .insert(uuid, Online::authenticated(entity_id, ip, mode));
            Decision::None
        } else if !st.loaded {
            st.online.insert(
                uuid,
                Online::locked(
                    entity_id,
                    ip,
                    original_mode(mode, previous),
                    anchor,
                    None,
                    deadline,
                ),
            );
            Decision::Storage
        } else {
            let session_is_fresh = st.sessions.get(&uuid).is_some_and(|session| {
                session.ip == ip && now.saturating_sub(session.last_seen) <= SESSION_MILLIS
            });
            if session_is_fresh {
                if let Some(account) = st.accounts.get_mut(&uuid)
                    && account.name != name
                {
                    account.name = name;
                    st.dirty = true;
                }
                if let Some(session) = st.sessions.get_mut(&uuid) {
                    session.last_seen = now;
                    st.dirty = true;
                }
                let restore = original_mode(mode, previous);
                st.online
                    .insert(uuid, Online::authenticated(entity_id, ip, mode));
                if mode == GameMode::Spectator && restore != GameMode::Spectator {
                    Decision::Restore(restore)
                } else {
                    Decision::None
                }
            } else if st.accounts.contains_key(&uuid) {
                st.online.insert(
                    uuid,
                    Online::locked(
                        entity_id,
                        ip,
                        original_mode(mode, previous),
                        anchor,
                        Some(Step::Login),
                        deadline,
                    ),
                );
                Decision::Show(Step::Login)
            } else if st.writable {
                st.online.insert(
                    uuid,
                    Online::locked(
                        entity_id,
                        ip,
                        original_mode(mode, previous),
                        anchor,
                        Some(Step::Register),
                        deadline,
                    ),
                );
                Decision::Show(Step::Register)
            } else {
                st.online.insert(
                    uuid,
                    Online::locked(
                        entity_id,
                        ip,
                        original_mode(mode, previous),
                        anchor,
                        None,
                        deadline,
                    ),
                );
                Decision::Storage
            }
        }
    };

    match decision {
        Decision::None => {}
        Decision::Show(step) => {
            lock_player(host, uuid);
            show_step(host, uuid, step);
        }
        Decision::Restore(mode) => {
            if !force_game_mode(host, uuid, mode) {
                set_restore_pending(uuid, true);
            }
        }
        Decision::Storage => {
            lock_player(host, uuid);
            show(host, uuid, dialog::ERR_STORAGE);
        }
    }
}

/// `player_logged_out`: forget the online entry, keep the session fresh, and make a best effort
/// to avoid saving a locked player as a spectator.
pub fn logged_out(host: &mut dyn ServerHost, uuid: u128) {
    let online = state().online.remove(&uuid);
    let Some(online) = online else {
        return;
    };
    if online.locked || online.restore_pending {
        let _ = restore_mode(host, uuid, online.original_mode);
    }
    if !online.locked {
        let now = current_ms(host);
        let mut st = state();
        if let Some(session) = st.sessions.get_mut(&uuid) {
            session.last_seen = now;
            st.dirty = true;
        }
    }
    let _ = flush(host);
}

/// `player_move`: a locked player may not move or turn.
pub fn moved(uuid: u128) -> Flow {
    let locked = state()
        .online
        .get(&uuid)
        .is_some_and(|online| online.locked);
    if locked {
        Flow::Cancel
    } else {
        Flow::Continue
    }
}

/// `entity_travel_to_dimension`: a locked player stays in the level they joined.
pub fn traveling(entity_id: u32) -> Flow {
    let locked = state()
        .online
        .values()
        .any(|online| online.locked && online.entity_id == entity_id);
    if locked {
        Flow::Cancel
    } else {
        Flow::Continue
    }
}

/// `server_tick` end (world running): move the clock, refresh sessions, hold locked players
/// at their anchor, retry refused dialogs and flush.
pub fn tick(host: &mut dyn ServerHost) {
    let next_clock = state().clock.saturating_add(1);
    // Refresh the wall clock once a minute, or on the first tick after a pause the next join
    // will read it again. The write and stat happen with no lock held.
    let wall = if next_clock % FLUSH_TICKS == 0 {
        let files = host.world_data_files();
        store::now_millis(files)
    } else {
        None
    };

    let now;
    let mut locked = Vec::new();
    let flush_now: bool;
    let load_now: bool;
    {
        let mut st = state();
        st.clock = next_clock;
        now = next_clock;
        if let Some(wall) = wall {
            st.wall_ok = true;
            st.now_millis = wall;
        }

        if now % (60 * TICKS_PER_SECOND) == 0 {
            st.attempts.retain(|_, attempts| {
                attempts.lockout_until > now
                    || now.saturating_sub(attempts.last) < ATTEMPT_KEEP_TICKS
            });
        }

        if now % SESSION_REFRESH_TICKS == 0 {
            let stamp = if st.wall_ok {
                st.now_millis
            } else {
                now.saturating_mul(50)
            };
            let refresh: Vec<u128> = st
                .online
                .iter()
                .filter(|(_, online)| !online.locked)
                .map(|(uuid, _)| *uuid)
                .collect();
            for uuid in refresh {
                if let Some(session) = st.sessions.get_mut(&uuid) {
                    session.last_seen = stamp;
                    st.dirty = true;
                }
            }
        }

        for (uuid, online) in &st.online {
            if online.locked || online.lock_pending || online.restore_pending {
                locked.push(LockedTick {
                    uuid: *uuid,
                    locked: online.locked,
                    anchor: online.anchor,
                    step: online.step,
                    dialog_pending: online.dialog_pending,
                    dialog_retry_at: online.dialog_retry_at,
                    dialog_retries: online.dialog_retries,
                    lock_pending: online.lock_pending,
                    restore_pending: online.restore_pending,
                    original_mode: online.original_mode,
                    auth_deadline: online.auth_deadline,
                    disconnecting: online.disconnecting,
                });
            }
        }

        flush_now = st.writable && st.dirty && now.saturating_sub(st.last_flush) >= FLUSH_TICKS;
        load_now = !st.loaded && now >= st.load_retry_at;
        if load_now {
            st.load_retry_at = now.saturating_add(LOAD_RETRY_TICKS);
        }
    }

    if load_now {
        load(host);
    }

    for item in locked {
        let Some(player) = host.player(item.uuid) else {
            continue;
        };

        if item.locked
            && !item.disconnecting
            && item.auth_deadline > 0
            && now >= item.auth_deadline
        {
            let reason = Text::literal(
                "You took too long to sign in. Reconnect to finish securing your account.",
            );
            match player.disconnect(host, reason) {
                Ok(true) => set_disconnecting(item.uuid),
                // The single-player owner cannot be kicked; a stale handle is already leaving.
                _ => complete(host, item.uuid, "Account connection timed out.", true),
            }
            continue;
        }
        if item.disconnecting {
            continue;
        }

        if item.locked
            && let Some(anchor) = item.anchor
            && let Some(position) = player.entity().position(host)
            && distance_sq(position, anchor) > ANCHOR_EPSILON_SQ
        {
            let _ = player.entity().teleport_to(host, anchor, None);
        }

        if item.lock_pending
            && (player.game_mode(host) == Some(GameMode::Spectator)
                || player.set_game_mode(host, GameMode::Spectator))
        {
            set_lock_pending(item.uuid, false);
        }

        if item.restore_pending && force_game_mode(host, item.uuid, item.original_mode) {
            set_restore_pending(item.uuid, false);
        }

        if !item.locked || !item.dialog_pending || now < item.dialog_retry_at {
            continue;
        }
        let dialog_id = match item.step {
            Some(step) => step.dialog(),
            None => dialog::ERR_STORAGE,
        };
        if player.show_dialog_id(host, dialog_id) {
            let mut st = state();
            if let Some(online) = st.online.get_mut(&item.uuid) {
                online.dialog_pending = false;
                online.dialog_retries = 0;
            }
        } else {
            let retries = item.dialog_retries.saturating_add(1);
            let mut give_up = false;
            {
                let mut st = state();
                if let Some(online) = st.online.get_mut(&item.uuid) {
                    online.dialog_retries = retries;
                    online.dialog_retry_at = now.saturating_add(RETRY_TICKS);
                    if retries >= MAX_DIALOG_RETRIES {
                        online.dialog_pending = false;
                        give_up = true;
                    }
                }
            }
            if give_up {
                let _ = player.tell(
                    host,
                    Text::literal("Could not open the PIN dialog. Please reconnect."),
                );
            }
        }
    }

    if flush_now {
        let _ = flush(host);
    }
}

/// A `custom_click_action` from one of our dialogs. Returns `Flow::Cancel` for our ids and
/// `Flow::Continue` for anything else, so other mods still see their own clicks.
pub fn clicked(host: &mut dyn ServerHost, event: &CustomClickActionEvent<'_>) -> Flow {
    let expected = match event.id {
        dialog::REGISTER_ACTION => Some(Step::Register),
        dialog::LOGIN_ACTION => Some(Step::Login),
        dialog::RESET_ACTION => Some(Step::Reset),
        dialog::RETRY | dialog::CANCEL | dialog::DISCONNECT => None,
        _ => return Flow::Continue,
    };

    let Some(player) = host.player(event.player) else {
        return Flow::Cancel;
    };
    if player.is_fake(host).unwrap_or(false) {
        return Flow::Cancel;
    }
    if !state().online.contains_key(&event.player) {
        // A dialog outlived our state (a race with a reconnect): close it so its
        // "Waiting for Server" overlay cannot stay up.
        let _ = player.clear_dialog(host);
        return Flow::Cancel;
    }

    let now = state().clock;

    // Retry and cancel run no PIN hash, so they are never rate limited.
    if event.id == dialog::RETRY {
        retry(host, event.player);
        return Flow::Cancel;
    }
    if event.id == dialog::CANCEL {
        cancel(host, event.player);
        return Flow::Cancel;
    }
    if event.id == dialog::DISCONNECT {
        disconnect(host, event.player);
        return Flow::Cancel;
    }

    let (step, locked, throttled) = {
        let mut st = state();
        let Some(online) = st.online.get_mut(&event.player) else {
            return Flow::Cancel;
        };
        let throttled = now.saturating_sub(online.last_action) < ACTION_COOLDOWN_TICKS;
        if !throttled {
            online.last_action = now;
        }
        if online.locked {
            // A form submission or a "Try again" is interaction: the 90-second clock restarts.
            online.auth_deadline = now.saturating_add(AUTH_TIMEOUT_TICKS);
        }
        (online.step, online.locked, throttled)
    };
    if throttled {
        // The clicked form is waiting for an answer; reopen it rather than leave it stuck.
        answer_stale(host, event.player);
        return Flow::Cancel;
    }

    let expected = expected.expect("cancel, disconnect and retry carry no step");
    if step != Some(expected) {
        // A stale form or a forged click: never act on a dialog the server is not showing,
        // but always answer so the client does not sit on "Waiting for Server".
        answer_stale(host, event.player);
        return Flow::Cancel;
    }
    match expected {
        // A held player logs in; a free player may register from `/reset_pin` with no account.
        Step::Login if !locked => {
            answer_stale(host, event.player);
            return Flow::Cancel;
        }
        Step::Reset if locked => {
            answer_stale(host, event.player);
            return Flow::Cancel;
        }
        _ => {}
    }

    match expected {
        Step::Register => register(host, event.player, event.name, event.payload),
        Step::Login => login(host, event.player, event.name, event.payload),
        Step::Reset => reset(host, event.player, event.name, event.payload),
    }
    Flow::Cancel
}

/// `/reset_pin`: open the PIN-change form for an authenticated player.
pub fn reset_command(host: &mut dyn ServerHost, source: &CommandSource) {
    let CommandSource::Player { player, .. } = source else {
        let _ = host
            .commands()
            .feedback(Text::literal("Only a player can reset a PIN."));
        return;
    };
    let uuid = player.uuid();
    if player.is_fake(host).unwrap_or(false) {
        return;
    }
    if !state().loaded {
        load(host);
    }

    let premium = player
        .profile(host)
        .is_some_and(|profile| profile.properties.iter().any(|property| property.name == "textures"));
    let (locked, has_account, writable, loaded) = {
        let st = state();
        (
            st.online
                .get(&uuid)
                .is_some_and(|online| online.locked),
            st.accounts.contains_key(&uuid),
            st.writable,
            st.loaded,
        )
    };

    if locked {
        let step = state().online.get(&uuid).and_then(|online| online.step);
        let _ = player.action_bar(host, Text::literal("Log in first."));
        match step {
            Some(step) => show_step(host, uuid, step),
            None => show(host, uuid, dialog::ERR_STORAGE),
        }
        return;
    }

    let unavailable =
        "Account storage is unavailable. Try again later, or contact an administrator.";
    if !loaded {
        let _ = player.tell(host, Text::literal(unavailable));
        return;
    }
    if !has_account {
        if premium {
            let _ = player.tell(
                host,
                Text::literal("Your account is secured by Microsoft; no PIN is needed."),
            );
            return;
        }
        if !writable {
            let _ = player.tell(host, Text::literal(unavailable));
            return;
        }
        set_step(uuid, Some(Step::Register));
        show(host, uuid, dialog::REGISTER_FREE);
        return;
    }

    if !writable {
        let _ = player.tell(host, Text::literal(unavailable));
        return;
    }
    set_step(uuid, Some(Step::Reset));
    show(host, uuid, dialog::RESET);
}

/// `/logout`: end the PIN session and hold the player at the login form.
///
/// The account and PIN stay; only the IP session is revoked, so a reconnect (or the player
/// choosing to log out) asks for the PIN again.
pub fn logout_command(host: &mut dyn ServerHost, source: &CommandSource) {
    let CommandSource::Player { player, .. } = source else {
        let _ = host
            .commands()
            .feedback(Text::literal("Only a player can log out."));
        return;
    };
    let uuid = player.uuid();
    if player.is_fake(host).unwrap_or(false) {
        return;
    }
    if !state().loaded {
        load(host);
    }

    let premium = player
        .profile(host)
        .is_some_and(|profile| profile.properties.iter().any(|property| property.name == "textures"));
    if premium {
        let _ = player.tell(
            host,
            Text::literal("Your account is secured by Microsoft; there is no PIN session to end."),
        );
        return;
    }

    let unavailable =
        "Account storage is unavailable. Try again later, or contact an administrator.";
    let (locked, has_account, writable, loaded) = {
        let st = state();
        (
            st.online
                .get(&uuid)
                .is_some_and(|online| online.locked),
            st.accounts.contains_key(&uuid),
            st.writable,
            st.loaded,
        )
    };

    if locked {
        let step = state().online.get(&uuid).and_then(|online| online.step);
        let _ = player.action_bar(host, Text::literal("Log in first."));
        match step {
            Some(step) => show_step(host, uuid, step),
            None => show(host, uuid, dialog::ERR_STORAGE),
        }
        return;
    }
    if !loaded || !writable {
        let _ = player.tell(host, Text::literal(unavailable));
        return;
    }
    if !has_account {
        let _ = player.tell(
            host,
            Text::literal("You have no PIN account to log out of."),
        );
        return;
    }

    let mode = player.game_mode(host).unwrap_or(GameMode::Survival);
    let previous = player.previous_game_mode(host).flatten();
    let restore = original_mode(mode, previous);
    let anchor = player.entity().position(host);
    let old_session = state().sessions.get(&uuid).cloned();

    let bytes = {
        let mut st = state();
        let now = st.clock.saturating_add(AUTH_TIMEOUT_TICKS);
        st.sessions.remove(&uuid);
        st.dirty = true;
        if let Some(online) = st.online.get_mut(&uuid) {
            online.locked = true;
            online.step = Some(Step::Login);
            online.anchor = anchor;
            online.original_mode = restore;
            online.dialog_pending = false;
            online.dialog_retries = 0;
            online.lock_pending = false;
            online.restore_pending = false;
            online.auth_deadline = now;
            online.disconnecting = false;
        }
        store::serialize(&st.accounts, &st.sessions, st.clock, st.next_salt)
    };

    if write_bytes(host, &bytes).is_err() {
        let mut st = state();
        if let Some(session) = old_session {
            st.sessions.insert(uuid, session);
        }
        if let Some(online) = st.online.get_mut(&uuid) {
            online.locked = false;
            online.step = None;
            online.anchor = None;
            online.original_mode = mode;
        }
        st.dirty = true;
        drop(st);
        let _ = player.tell(
            host,
            Text::literal("Account storage is unavailable; the logout was not saved."),
        );
        return;
    }

    lock_player(host, uuid);
    show_step(host, uuid, Step::Login);
    let _ = player.action_bar(host, Text::literal("Logged out."));
}

// ---------------------------------------------------------------------------------------------
// Form handlers
// ---------------------------------------------------------------------------------------------

fn register(host: &mut dyn ServerHost, uuid: u128, name: &str, payload: Option<&Tag>) {
    let locked = state()
        .online
        .get(&uuid)
        .is_some_and(|online| online.locked);
    let error = |base| if locked { base } else { dialog::free(base) };

    let Some(mut new_pin) = payload_string(payload, "new_pin") else {
        show(host, uuid, error(dialog::ERR_INVALID));
        return;
    };
    let Some(mut confirm) = payload_string(payload, "confirm_pin") else {
        show(host, uuid, error(dialog::ERR_INVALID));
        return;
    };

    if !pin::valid(&new_pin) {
        show(host, uuid, error(dialog::ERR_INVALID));
        return;
    }
    if new_pin != confirm {
        show(host, uuid, error(dialog::ERR_MISMATCH));
        return;
    }

    let (salt, writable, already) = {
        let st = state();
        (
            pin::new_salt(uuid, st.clock, st.next_salt),
            st.writable,
            st.accounts.contains_key(&uuid),
        )
    };
    if already {
        if locked {
            // The file changed under a form that was already open: send them to login.
            set_step(uuid, Some(Step::Login));
            show(host, uuid, dialog::ERR_ALREADY);
        } else {
            // They are already in the game; nothing to hold, and no login form to trap them in.
            if let Some(player) = host.player(uuid) {
                let _ = player.clear_dialog(host);
                let _ = player.tell(
                    host,
                    Text::literal("An account already exists. Use /reset_pin to change its PIN."),
                );
            }
            set_step(uuid, None);
        }
        return;
    }
    if !writable {
        show(host, uuid, error(dialog::ERR_STORAGE));
        return;
    }

    let hash = pin::derive(&new_pin, &salt, pin::ITERATIONS);
    new_pin.clear();
    confirm.clear();

    let now = current_ms(host);
    let name = clean_name(name);
    let bytes = {
        let mut st = state();
        let ip = st
            .online
            .get(&uuid)
            .map(|online| online.ip.clone())
            .unwrap_or_else(|| "local".to_owned());
        st.accounts.insert(
            uuid,
            store::Account {
                name,
                salt,
                hash,
                iterations: pin::ITERATIONS,
                created: now,
                updated: now,
            },
        );
        st.sessions.insert(
            uuid,
            store::Session {
                ip,
                last_seen: now,
            },
        );
        st.next_salt = st.next_salt.wrapping_add(1);
        st.attempts.remove(&uuid);
        if let Some(online) = st.online.get_mut(&uuid) {
            online.step = None;
        }
        st.dirty = true;
        store::serialize(&st.accounts, &st.sessions, st.clock, st.next_salt)
    };

    if write_bytes(host, &bytes).is_err() {
        let mut st = state();
        st.accounts.remove(&uuid);
        st.sessions.remove(&uuid);
        st.dirty = true;
        drop(st);
        show(host, uuid, error(dialog::ERR_STORAGE));
        return;
    }

    complete(host, uuid, "Account secured.", true);
}

fn login(host: &mut dyn ServerHost, uuid: u128, name: &str, payload: Option<&Tag>) {
    let Some(mut entered) = payload_string(payload, "pin") else {
        fail_attempt(host, uuid, dialog::ERR_WRONG, true);
        return;
    };
    if entered.is_empty() || entered.len() > 64 {
        fail_attempt(host, uuid, dialog::ERR_WRONG, true);
        return;
    }

    let (account, ip, writable, locked_out) = {
        let st = state();
        (
            st.accounts.get(&uuid).cloned(),
            st.online
                .get(&uuid)
                .map(|online| online.ip.clone())
                .unwrap_or_else(|| "local".to_owned()),
            st.writable,
            st.attempts
                .get(&uuid)
                .is_some_and(|attempts| st.clock < attempts.lockout_until),
        )
    };
    if locked_out {
        entered.clear();
        show(host, uuid, dialog::ERR_LOCKED);
        return;
    }
    let Some(account) = account else {
        entered.clear();
        set_step(uuid, Some(Step::Register));
        show(host, uuid, dialog::REGISTER);
        return;
    };

    let hash = pin::derive(&entered, &account.salt, account.iterations);
    entered.clear();
    if !pin::same_digest(&hash, &account.hash) {
        fail_attempt(host, uuid, dialog::ERR_WRONG, true);
        return;
    }

    let now = current_ms(host);
    let name = clean_name(name);
    let bytes = {
        let mut st = state();
        if let Some(stored) = st.accounts.get_mut(&uuid)
            && stored.name != name
        {
            stored.name = name;
            stored.updated = now;
        }
        st.sessions.insert(
            uuid,
            store::Session {
                ip,
                last_seen: now,
            },
        );
        st.attempts.remove(&uuid);
        if let Some(online) = st.online.get_mut(&uuid) {
            online.step = None;
        }
        st.dirty = true;
        store::serialize(&st.accounts, &st.sessions, st.clock, st.next_salt)
    };

    // A session write failure must not keep an honest player out: the in-memory session still
    // works, and the next flush tries again.
    if writable {
        let _ = write_bytes(host, &bytes);
    }

    complete(host, uuid, "Welcome back.", true);
}

fn reset(host: &mut dyn ServerHost, uuid: u128, name: &str, payload: Option<&Tag>) {
    // A reset form is always shown to a player who is already in the game; its notices can be
    // closed with Escape.
    let Some(mut current) = payload_string(payload, "current_pin") else {
        show(host, uuid, dialog::ERR_WRONG_CURRENT_FREE);
        return;
    };
    let Some(mut new_pin) = payload_string(payload, "new_pin") else {
        current.clear();
        show(host, uuid, dialog::ERR_INVALID_FREE);
        return;
    };
    let Some(mut confirm) = payload_string(payload, "confirm_pin") else {
        current.clear();
        new_pin.clear();
        show(host, uuid, dialog::ERR_INVALID_FREE);
        return;
    };

    if !pin::valid(&new_pin) {
        current.clear();
        new_pin.clear();
        confirm.clear();
        show(host, uuid, dialog::ERR_INVALID_FREE);
        return;
    }
    if new_pin != confirm {
        current.clear();
        new_pin.clear();
        confirm.clear();
        show(host, uuid, dialog::ERR_MISMATCH_FREE);
        return;
    }
    if current.is_empty() || current.len() > 64 {
        current.clear();
        new_pin.clear();
        confirm.clear();
        fail_attempt(host, uuid, dialog::ERR_WRONG_CURRENT_FREE, false);
        return;
    }

    let (account, ip, writable, locked_out) = {
        let st = state();
        (
            st.accounts.get(&uuid).cloned(),
            st.online
                .get(&uuid)
                .map(|online| online.ip.clone())
                .unwrap_or_else(|| "local".to_owned()),
            st.writable,
            st.attempts
                .get(&uuid)
                .is_some_and(|attempts| st.clock < attempts.lockout_until),
        )
    };
    if locked_out {
        current.clear();
        new_pin.clear();
        confirm.clear();
        show(host, uuid, dialog::ERR_LOCKED_FREE);
        return;
    }
    let Some(account) = account else {
        current.clear();
        new_pin.clear();
        confirm.clear();
        set_step(uuid, Some(Step::Register));
        show(host, uuid, dialog::REGISTER_FREE);
        return;
    };

    let current_hash = pin::derive(&current, &account.salt, account.iterations);
    current.clear();
    if !pin::same_digest(&current_hash, &account.hash) {
        new_pin.clear();
        confirm.clear();
        fail_attempt(host, uuid, dialog::ERR_WRONG_CURRENT_FREE, false);
        return;
    }
    if !writable {
        new_pin.clear();
        confirm.clear();
        show(host, uuid, dialog::ERR_STORAGE_FREE);
        return;
    }

    let now = current_ms(host);
    let salt = {
        let st = state();
        pin::new_salt(uuid, st.clock, st.next_salt)
    };
    let new_hash = pin::derive(&new_pin, &salt, pin::ITERATIONS);
    new_pin.clear();
    confirm.clear();
    let name = clean_name(name);
    let old_account = account.clone();
    let old_session = state().sessions.get(&uuid).cloned();

    let bytes = {
        let mut st = state();
        st.accounts.insert(
            uuid,
            store::Account {
                name,
                salt,
                hash: new_hash,
                iterations: pin::ITERATIONS,
                created: old_account.created,
                updated: now,
            },
        );
        // Replacing the session revokes the previous IP's cached login.
        st.sessions.insert(
            uuid,
            store::Session {
                ip,
                last_seen: now,
            },
        );
        st.next_salt = st.next_salt.wrapping_add(1);
        st.attempts.remove(&uuid);
        if let Some(online) = st.online.get_mut(&uuid) {
            online.step = None;
        }
        st.dirty = true;
        store::serialize(&st.accounts, &st.sessions, st.clock, st.next_salt)
    };

    if write_bytes(host, &bytes).is_err() {
        let mut st = state();
        st.accounts.insert(uuid, old_account);
        if let Some(session) = old_session {
            st.sessions.insert(uuid, session);
        } else {
            st.sessions.remove(&uuid);
        }
        // The form is still the one the player must answer; retrying reopens it.
        if let Some(online) = st.online.get_mut(&uuid) {
            online.step = Some(Step::Reset);
        }
        st.dirty = true;
        drop(st);
        show(host, uuid, dialog::ERR_STORAGE_FREE);
        return;
    }

    complete(
        host,
        uuid,
        "PIN changed. Other sessions were signed out.",
        false,
    );
}

/// The register/login form's Disconnect button: leave instead of being held at the form.
///
/// A dedicated server drops the connection. The single-player owner cannot be kicked, so the
/// fallback lets them back into their own world rather than trapping them behind the dialog.
fn disconnect(host: &mut dyn ServerHost, uuid: u128) {
    let locked = state()
        .online
        .get(&uuid)
        .is_some_and(|online| online.locked);
    if !locked {
        answer_stale(host, uuid);
        return;
    }
    let Some(player) = host.player(uuid) else {
        return;
    };
    let reason = Text::literal(
        "Disconnected from Easy Auth. Rejoin to finish securing your account.",
    );
    match player.disconnect(host, reason) {
        Ok(true) => set_disconnecting(uuid),
        // Stale/unavailable means they are already leaving or gone; the single-player owner
        // cannot be kicked at all. Neither should stay stuck on "Waiting for Server".
        _ => complete(host, uuid, "Account connection cancelled.", true),
    }
}

/// The `/reset_pin` form's Cancel button: close it and keep the session as it was.
fn cancel(host: &mut dyn ServerHost, uuid: u128) {
    let (step, locked) = {
        let st = state();
        (
            st.online.get(&uuid).and_then(|online| online.step),
            st.online
                .get(&uuid)
                .is_some_and(|online| online.locked),
        )
    };
    if step == Some(Step::Reset) && !locked {
        set_step(uuid, None);
        if let Some(player) = host.player(uuid) {
            let _ = player.clear_dialog(host);
            let _ = player.action_bar(host, Text::literal("PIN change cancelled."));
        }
    } else {
        // A stale or forged cancel must not clear a held form: reopen what is current.
        answer_stale(host, uuid);
    }
}

/// The error dialog's "Try again": show the form the server is still waiting for.
fn retry(host: &mut dyn ServerHost, uuid: u128) {
    if !state().loaded {
        load(host);
    }
    {
        // Clicking "Try again" is interaction: restart the held form's 90-second clock.
        let mut st = state();
        let now = st.clock;
        if let Some(online) = st.online.get_mut(&uuid)
            && online.locked
        {
            online.auth_deadline = now.saturating_add(AUTH_TIMEOUT_TICKS);
        }
    }
    let (step, locked, has_account, writable, loaded) = {
        let st = state();
        (
            st.online.get(&uuid).and_then(|online| online.step),
            st.online.get(&uuid).is_some_and(|online| online.locked),
            st.accounts.contains_key(&uuid),
            st.writable,
            st.loaded,
        )
    };
    if step.is_none() && !locked {
        // Nothing is being asked any more; close the error's waiting screen.
        if let Some(player) = host.player(uuid) {
            let _ = player.clear_dialog(host);
        }
        return;
    }
    if !loaded {
        show(
            host,
            uuid,
            if locked {
                dialog::ERR_STORAGE
            } else {
                dialog::ERR_STORAGE_FREE
            },
        );
        return;
    }

    if locked {
        match step {
            Some(Step::Register) => {
                if has_account {
                    set_step(uuid, Some(Step::Login));
                    show(host, uuid, dialog::LOGIN);
                } else if writable {
                    show(host, uuid, dialog::REGISTER);
                } else {
                    show(host, uuid, dialog::ERR_STORAGE);
                }
            }
            Some(Step::Login) | Some(Step::Reset) | None => {
                if has_account {
                    set_step(uuid, Some(Step::Login));
                    show(host, uuid, dialog::LOGIN);
                } else if writable {
                    set_step(uuid, Some(Step::Register));
                    show(host, uuid, dialog::REGISTER);
                } else {
                    show(host, uuid, dialog::ERR_STORAGE);
                }
            }
        }
        return;
    }

    match step {
        Some(Step::Reset) => {
            if has_account {
                show(host, uuid, dialog::RESET);
            } else if writable {
                set_step(uuid, Some(Step::Register));
                show(host, uuid, dialog::REGISTER_FREE);
            } else {
                show(host, uuid, dialog::ERR_STORAGE_FREE);
            }
        }
        Some(Step::Register) => {
            if has_account {
                // Already registered while the free registration form was open.
                if let Some(player) = host.player(uuid) {
                    let _ = player.clear_dialog(host);
                    let _ = player.tell(
                        host,
                        Text::literal(
                            "An account already exists. Use /reset_pin to change its PIN.",
                        ),
                    );
                }
                set_step(uuid, None);
            } else if writable {
                show(host, uuid, dialog::REGISTER_FREE);
            } else {
                show(host, uuid, dialog::ERR_STORAGE_FREE);
            }
        }
        Some(Step::Login) | None => {
            // An unlocked player has no login form: close whatever error is showing.
            if let Some(player) = host.player(uuid) {
                let _ = player.clear_dialog(host);
            }
            set_step(uuid, None);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Host helpers
// ---------------------------------------------------------------------------------------------

fn load(host: &mut dyn ServerHost) {
    let result = {
        let files = host.world_data_files();
        store::load(files)
    };
    let wall = {
        let files = host.world_data_files();
        store::now_millis(files)
    };
    match result {
        Ok(mut loaded) => {
            // A session for an account that is not in the file (deleted by hand, or its record
            // was corrupted and skipped) must not authenticate anyone.
            {
                let accounts = &loaded.accounts;
                loaded.sessions.retain(|uuid, _| accounts.contains_key(uuid));
            }
            let mut st = state();
            // A retry after the clock already moved must not move it backwards.
            let clock = st.clock.max(loaded.clock);
            st.accounts = loaded.accounts;
            st.sessions = loaded.sessions;
            st.clock = clock;
            st.next_salt = loaded.next_salt;
            st.loaded = true;
            st.writable = loaded.writable;
            st.dirty = false;
            st.last_flush = clock;
            st.problem = loaded.problem;
            if let Some(wall) = wall {
                st.wall_ok = true;
                st.now_millis = wall;
            } else if !st.wall_ok {
                st.now_millis = clock.saturating_mul(50);
            }
        }
        Err(error) => {
            let mut st = state();
            st.loaded = false;
            st.writable = false;
            st.problem = Some(error);
            if let Some(wall) = wall {
                st.wall_ok = true;
                st.now_millis = wall;
            }
        }
    }
}

/// The wall clock, falling back to 50 ms per server tick when the platform reports no file
/// times. Read it before taking any lock: it calls the host.
fn current_ms(host: &mut dyn ServerHost) -> u64 {
    let wall = {
        let files = host.world_data_files();
        store::now_millis(files)
    };
    let mut st = state();
    if let Some(wall) = wall {
        st.wall_ok = true;
        st.now_millis = wall;
    }
    if st.wall_ok {
        st.now_millis
    } else {
        st.clock.saturating_mul(50)
    }
}

fn flush(host: &mut dyn ServerHost) -> Result<(), String> {
    let bytes = {
        let st = state();
        if !st.writable {
            return Ok(());
        }
        store::serialize(&st.accounts, &st.sessions, st.clock, st.next_salt)
    };
    match write_bytes(host, &bytes) {
        Ok(()) => {
            let mut st = state();
            st.dirty = false;
            st.last_flush = st.clock;
            Ok(())
        }
        Err(error) => {
            let mut st = state();
            st.problem = Some(error.clone());
            Err(error)
        }
    }
}

fn write_bytes(host: &mut dyn ServerHost, bytes: &[u8]) -> Result<(), String> {
    let files = host.world_data_files();
    store::write(files, bytes)
}

fn lock_player(host: &mut dyn ServerHost, uuid: u128) {
    let Some(player) = host.player(uuid) else {
        return;
    };
    if player.game_mode(host) == Some(GameMode::Spectator) {
        return;
    }
    if !player.set_game_mode(host, GameMode::Spectator) {
        set_lock_pending(uuid, true);
    }
}

/// Gives the player `mode` back, best effort, without forcing a packet.
fn restore_mode(host: &mut dyn ServerHost, uuid: u128, mode: GameMode) -> bool {
    if mode == GameMode::Spectator {
        return true;
    }
    let Some(player) = host.player(uuid) else {
        return false;
    };
    if player.game_mode(host) == Some(mode) {
        return true;
    }
    player.set_game_mode(host, mode)
}

/// Puts the player back in `mode` and makes sure the client is told.
///
/// A plain `set_game_mode` is skipped when the server already thinks the player is in `mode`,
/// but a client can be left on the spectator screen after the dialog/join race. A real
/// transition through another mode re-sends the game-mode packet (and resets a spectating
/// camera). If the API path does nothing, the console `/gamemode` path is tried as well.
fn force_game_mode(host: &mut dyn ServerHost, uuid: u128, mode: GameMode) -> bool {
    if mode == GameMode::Spectator {
        return true;
    }
    let Some(player) = host.player(uuid) else {
        return false;
    };
    let intermediate = if mode == GameMode::Adventure {
        GameMode::Survival
    } else {
        GameMode::Adventure
    };
    let _ = player.set_game_mode(host, intermediate);
    if player.set_game_mode(host, mode) || player.game_mode(host) == Some(mode) {
        return true;
    }
    if let Some(name) = player.name(host) {
        let _ = host
            .commands()
            .run_command(&format!("gamemode {} {}", mode.name(), name));
    }
    player.game_mode(host) == Some(mode)
}

fn complete(host: &mut dyn ServerHost, uuid: u128, message: &str, restore: bool) {
    let mode = {
        let mut st = state();
        st.online.get_mut(&uuid).map(|online| {
            online.locked = false;
            online.step = None;
            online.anchor = None;
            online.dialog_pending = false;
            online.dialog_retries = 0;
            online.lock_pending = false;
            online.restore_pending = false;
            online.auth_deadline = 0;
            online.disconnecting = false;
            online.original_mode
        })
    };

    if let Some(player) = host.player(uuid) {
        // Always close the dialog, even if the online entry vanished: the client is on a
        // "Waiting for Server" overlay until it hears from us.
        let _ = player.clear_dialog(host);
        if let Some(mode) = mode
            && restore
            && mode != GameMode::Spectator
            && !force_game_mode(host, uuid, mode)
        {
            set_restore_pending(uuid, true);
            let _ = player.tell(
                host,
                Text::literal("Could not restore your game mode; reconnecting will fix it."),
            );
        }
        let _ = player.action_bar(host, Text::literal(message));
    }
    let _ = flush(host);
}

fn show(host: &mut dyn ServerHost, uuid: u128, dialog_id: &str) {
    let Some(player) = host.player(uuid) else {
        return;
    };
    if player.show_dialog_id(host, dialog_id) {
        let mut st = state();
        if let Some(online) = st.online.get_mut(&uuid) {
            online.dialog_pending = false;
            online.dialog_retries = 0;
        }
        return;
    }

    // The client may be on a "Waiting for Server" overlay from the dialog this replaces.
    let _ = player.clear_dialog(host);

    let (locked, now) = {
        let st = state();
        (
            st.online.get(&uuid).is_some_and(|online| online.locked),
            st.clock,
        )
    };
    if locked {
        let mut st = state();
        if let Some(online) = st.online.get_mut(&uuid) {
            online.dialog_pending = true;
            online.dialog_retry_at = now.saturating_add(RETRY_TICKS);
            online.dialog_retries = 0;
        }
    } else {
        let _ = player.tell(
            host,
            Text::literal("Could not open the PIN dialog. Please reconnect."),
        );
    }
}

fn show_step(host: &mut dyn ServerHost, uuid: u128, step: Step) {
    show(host, uuid, step.dialog());
}

/// Answers a click the server is not taking action on: reopen the current form, or close the
/// dialog if the player is already authenticated. A dialog waiting for a response that never
/// comes stays on screen as "Waiting for Server".
fn answer_stale(host: &mut dyn ServerHost, uuid: u128) {
    let step = state().online.get(&uuid).and_then(|online| online.step);
    match step {
        Some(step) => show_step(host, uuid, step),
        None => {
            if let Some(player) = host.player(uuid) {
                let _ = player.clear_dialog(host);
            }
        }
    }
}

fn fail_attempt(
    host: &mut dyn ServerHost,
    uuid: u128,
    error_dialog: &'static str,
    locked: bool,
) {
    let now = state().clock;
    let locked_out = {
        let mut st = state();
        let attempts = st.attempts.entry(uuid).or_default();
        attempts.failures = attempts.failures.saturating_add(1);
        attempts.last = now;
        if attempts.failures >= MAX_FAILURES {
            attempts.failures = 0;
            attempts.lockout_until = now.saturating_add(LOCKOUT_TICKS);
            true
        } else {
            false
        }
    };
    show(
        host,
        uuid,
        if locked_out {
            if locked {
                dialog::ERR_LOCKED
            } else {
                dialog::ERR_LOCKED_FREE
            }
        } else {
            error_dialog
        },
    );
}

fn payload_string(payload: Option<&Tag>, key: &str) -> Option<String> {
    let value = payload?.get(key)?;
    let Tag::String(value) = value else {
        return None;
    };
    // PINs are at most 16 bytes; anything far larger is not one and is not worth converting.
    if value.0.len() > 64 {
        return None;
    }
    value.to_string().ok()
}

fn set_step(uuid: u128, step: Option<Step>) {
    let mut st = state();
    if let Some(online) = st.online.get_mut(&uuid) {
        online.step = step;
    }
}

fn set_lock_pending(uuid: u128, pending: bool) {
    let mut st = state();
    if let Some(online) = st.online.get_mut(&uuid) {
        online.lock_pending = pending;
    }
}

fn set_restore_pending(uuid: u128, pending: bool) {
    let mut st = state();
    if let Some(online) = st.online.get_mut(&uuid) {
        online.restore_pending = pending;
    }
}

fn set_disconnecting(uuid: u128) {
    let mut st = state();
    if let Some(online) = st.online.get_mut(&uuid) {
        online.disconnecting = true;
        online.auth_deadline = 0;
    }
}

fn original_mode(mode: GameMode, previous: Option<GameMode>) -> GameMode {
    // A player who joins as a spectator was probably left that way by this mod after an earlier
    // disconnect before authenticating. Vanilla remembers the mode before that, so give it back;
    // a fresh spectator has nothing better than survival.
    if mode != GameMode::Spectator {
        return mode;
    }
    match previous {
        Some(mode) if mode != GameMode::Spectator => mode,
        _ => GameMode::Survival,
    }
}

fn clean_name(name: &str) -> String {
    let cleaned: String = name.chars().filter(|ch| !ch.is_control()).take(64).collect();
    if cleaned.is_empty() {
        "player".to_owned()
    } else {
        cleaned
    }
}

fn distance_sq(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = a[0] - b[0];
    let dy = a[1] - b[1];
    let dz = a[2] - b[2];
    dx * dx + dy * dy + dz * dz
}
