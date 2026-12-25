# Easy Auth

A Horizon **WASM** mod, **server-side only**: PIN accounts for offline-mode servers. A player the
server did not authenticate joins as a spectator, held at the join spot, and answers the
**Secure Account Connection** dialog. A successful login is cached per IP for 30 minutes;
`/reset_pin` changes a PIN after checking the current one; `/logout` revokes the IP session
and returns the player to the login form.

## Ground rules
- **Server-side only** (`side = "server"`). The forms are vanilla 26.3 dialogs contributed as
  data-pack JSON from `data_pack_files` and opened with `PlayerRef::show_dialog_id`; never
  register items, blocks, entities or assets.
- **Never hold the auth mutex across a host call.** A host call can fire one of our hooks again
  (`set_game_mode`, `teleport_to`), and a wasm mutex taken twice panics and stops the mod. Read
  values, drop the lock, call the host, re-lock to record. `src/auth/mod.rs` follows this.
- **No system clock on wasm.** Wall time comes from the modification time of
  `horizon-mod-data/easy_auth/clock.dat` (`store::now_millis`), with a 50 ms/tick fallback.
  Sessions are wall-clock milliseconds, not ticks, because Horizon pauses an empty server.
- **No dependency but the API crate.** SHA-256 is implemented in `src/auth/sha256.rs`; the
  KDF is `src/auth/pin.rs` (a single salted SHA-256 round to fit the low-end wasm hook budget, constant-time compare).
- **Fail closed on data it does not understand.** A state file with an unknown record is read
  but not overwritten (`store::Loaded::writable`).

## Layout
- `src/lib.rs` — hook wiring only.
- `src/auth/mod.rs` — the flow: locking, login/registration, IP sessions, `/reset_pin`,
  `/logout`, the per-tick anchor/refresh, dialogs and error notices.
- `src/auth/dialog.rs` — the vanilla dialog JSON. Each error has a held variant (a locked
  player cannot escape it) and a `_free` variant (a player in the game can).
- `src/auth/store.rs` — `state.txt` and `clock.dat`.
- `src/auth/pin.rs` — PIN rules, salt, iterated hash.
- `src/auth/sha256.rs` — dependency-free SHA-256.

## Behaviour that is easy to break
- Premium detection is the profile's `textures` property: only an authenticated login has it.
  On an offline-mode server everyone registers; there is no trustworthy signal otherwise.
- A player who disconnects while locked may save as spectator. `original_mode` uses
  `previous_game_mode` (vanilla's saved previous mode) so the next login gives the real mode
  back. `lock_pending` and `restore_pending` are separate: one retries spectator, the other
  retries the player's own mode.
- A session only authenticates an account that is still in the state file (`load` retains
  sessions by account).
- `/reset_pin` is a free (unlocked) form with a **Cancel** button (`easy_auth:cancel`); the
  cancel handler only clears a reset step, never a held login/register form. Registration and
  login are held forms. A free registration is only for a player already in the game whose
  account is missing.
- The held register/login forms have a **Disconnect** button (`easy_auth:disconnect`).
  `player_disconnect` drops a dedicated connection; the single-player owner cannot be kicked,
  so the fallback calls `complete` to let them into their own world instead of trapping them
  behind the dialog.
- A held player times out after **90 s** (`AUTH_TIMEOUT_TICKS`, `auth_deadline`); every form
  click and **Try again** restarts it. The timeout disconnects on a dedicated server and falls
  back to `complete` for the owner. `disconnecting` stops a second kick while the poll runs.
  Only locked players time out: the free `/reset_pin` form does not.

## Build and test
- `./build.sh`: `cargo horizon-mod build --wasm`, then installs into **Easy Auth Dev**.
- `./play.sh [--world Test --creative]`: starts that instance.
- `cargo test --lib` (Rust 1.99.1 override), `cargo horizon-mod check`.
- Pinned to Horizon `0342a42` (Dec 25 nightly, game 26.3): `[package.metadata.horizon] sdk`.
- `.github/workflows/build.yml` builds against the server's game source on pushes to `build`
  and uploads a draft release `v<version>`.
