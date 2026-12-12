# Easy Auth

PIN accounts for **offline-mode** Minecraft servers. A player the server did not authenticate
joins as a spectator, held in place, with a dialog titled **Secure Account Connection** in front
of them. New players create a PIN; returning players enter it. A successful login is remembered
for their IP for 30 minutes, and `/reset_pin` changes a PIN after checking the current one.

A [Horizon](https://gitlab.com/horizon-rust/horizon) **WebAssembly** mod, **server-side only**:
install it on the server (or in single player) and players join with a plain vanilla client.
The forms are vanilla 26.3 dialogs, so there is nothing to download and no client mod.

---

## What a player sees

| When | What happens |
| --- | --- |
| First join | Spectator mode, held at the join spot, **Secure Account Connection** dialog: **Create new PIN** / **Confirm new PIN** / **Register**, or **Disconnect**. |
| Return join, no cached session | The same dialog with one field, **PIN**, **Login**, or **Disconnect**. |
| Return join, same IP, within 30 minutes | Straight into the game; no dialog. |
| Authenticated | Their normal game mode is restored (survival for a fresh join) and the dialog closes. |
| `/reset_pin` | **Current PIN** / **Create new PIN** / **Confirm new PIN**, then **Change PIN** or **Cancel**. |
| `/logout` | Revokes the IP session, returns them to spectator and shows the **PIN** login form. |

The player cannot move, turn, change dimension or interact until they authenticate. They keep
their inventory; they are only held in spectator mode.

The register and login forms also have **Disconnect**, so a player is never trapped behind the
dialog. On a dedicated server it drops the connection. The single-player owner cannot be kicked
(`/kick` refuses the owner), so there the fallback lets them back into their own world.

A held player who does not submit the form for **90 seconds** is disconnected automatically
(also after `/logout`). Any form submission or **Try again** click restarts the 90 seconds.
The single-player owner cannot be kicked, so the timeout releases them instead.

## PIN rules

- 6 to 16 characters.
- Printable ASCII only: space (`0x20`) through `~` (`0x7E`).
- The two fields must match on registration and PIN change.
- Five wrong entries lock the account out of PIN entry for one minute. The lock is per account,
  not per connection, so reconnecting does not reset it.

## Sessions and `/reset_pin`

- A successful registration or login writes a session for the player's **IP address** (the
  address the proxy forwards, behind Velocity).
- The session is refreshed while the player is online and stays valid for **30 minutes** after
  they stop playing. A reconnect from the same IP in that window skips the PIN.
- Sessions are keyed by account as well as IP: another player on the same IP still has to log in
  to their own account.
- Changing a PIN revokes the account's previous session, then immediately arms a fresh one for
  the connection that proved the current PIN. Other IPs are signed out.
- `/logout` removes the account's session and puts the player back on the login form. The
  account and PIN stay; the next join (or the same connection) asks for the PIN again.
- The 30-minute window is wall-clock time, not server ticks, so it keeps running while the
  server is paused (Horizon pauses an empty server) and while the server is shut down. A
  restart does not revive a session older than 30 minutes.
- The mod has no system clock of its own: it reads wall time from a tiny `clock.dat` file's
  modification time in the same folder. If the platform reports no file times, it falls back
  to 50 ms per server tick.

## Real Microsoft accounts

`Easy Auth` lets a genuinely authenticated player straight in: it treats a player whose profile
carries a `textures` property as a Microsoft account. That property exists only when the server
authenticated the player (online mode, or a proxy forwarding the signed profile).

**On an offline-mode server this cannot work, and the mod does not pretend it does.** Offline
mode does not authenticate anyone: a real account and someone typing the same name are
indistinguishable to the server. Everyone on such a server registers a PIN. If you want real
accounts to skip the PIN, run the server in online mode; then only authenticated accounts can
join and the PIN is never needed.

Offline UUIDs are derived from the name, so an offline account follows the name: changing the
name makes a new account, and the first person to join with a name registers it. That is
inherent to offline mode, not a choice this mod makes.

If a held player closes a dialog from their client's own pause menu, the server is not told;
they stay locked. Reconnecting shows the form again.

## Where the data lives

```
<world>/horizon-mod-data/easy_auth/state.txt
<world>/horizon-mod-data/easy_auth/clock.dat
```

Both files are copied, backed up and deleted with the world. `state.txt` is plain text, one
tab-separated record per line; `clock.dat` is a tiny file whose modification time is the mod's
wall clock:

```
easy_auth	1
clock	<server ticks>
next	<next salt counter>
account	<uuid>	<name>	<salt>	<hash>	<iterations>	<created ms>	<updated ms>
session	<uuid>	<ip or ->	<last seen ms>
```

No PIN is ever stored. Each account keeps a random 16-byte salt and a SHA-256 hash iterated
once (a single salted SHA-256, fast enough for a low-end ARM VPS's ~100 ms wasm hook budget); a login recomputes it and compares in constant time. A file written by a newer
version, or one with a record this version does not understand, is read for what it can give but
**never overwritten**.

Back up the world and you have backed up the accounts.

### Forgot a PIN

There is no in-game recovery by design. An administrator can stop the server, delete the
`account` and `session` lines for that player's UUID from `state.txt`, and restart. The player
then registers a new PIN. Deleting the whole file makes every player register again.

## Security notes

- **The PIN is visible while it is typed.** Vanilla 26.3 dialog text inputs have no password
  mask, and the mod is server-side only, so it cannot draw one. A resource pack cannot target
  just that field. A client mod could replace the dialog screen (`screen_opening`), but then
  every player would have to install it; a button-based PIN pad would keep it server-side at
  the cost of a very different PIN entry.
- **Offline mode is not encrypted.** The client sends the form values to the server; without
  online-mode encryption a network eavesdropper can read them. Do not reuse an important
  password as a PIN.
- **An IP is a trust boundary, not a person.** Anyone who can connect from the same IP can
  reuse the session for that account. Sessions are still per account, and the PIN is required
  from any other address.
- The mod never sends the hash or salt to a client and never logs a PIN.
- Five wrong PINs in a row lock the account's PIN entry for a minute; submissions are also
  limited to one every half second, so the deliberately slow hash cannot be used to stall the
  server.

## Commands

- `/reset_pin` — change the PIN. Available to every player; requires being logged in, unless
  the player has no account yet (then it opens registration). **Cancel** closes the form
  without changing anything.
- `/logout` — revoke the IP session and return to the login form. Microsoft-authenticated
  players are told no PIN session exists.

## Building

Requires `cargo-horizon-mod` built from the pinned Horizon commit (`Cargo.toml`,
`[package.metadata.horizon] sdk`) and Rust 1.99.1 with the `wasm32-unknown-unknown` target.
This folder has `rustup override set 1.99.1` locally; the package refuses a
`rust-toolchain.toml`, so a fresh clone needs the same override (or `cargo +1.99.1`).

```sh
./build.sh   # build mod.wasm, pack the .hmod, install it into the "Easy Auth Dev" instance
./play.sh    # start that instance (extra arguments go to `easy-horizon play`)
```

Checks:

```sh
cargo +1.99.1 test --lib
cargo horizon-mod check
cargo horizon-mod check target/horizon-mod/easy_auth.hmod
```

The GitHub workflow on the `build` branch runs the unit tests, builds against the server's
exact game source, checks the package the way the registry does, and uploads it to a draft
release `v<version>`.

## Layout

- `src/lib.rs` — hook wiring only.
- `src/auth/mod.rs` — the flow: who is locked, login/registration, sessions, `/reset_pin`, the
  per-tick anchor and flushes.
- `src/auth/dialog.rs` — the vanilla dialog JSON contributed as a data pack.
- `src/auth/store.rs` — the world's `state.txt` format.
- `src/auth/pin.rs` — PIN rules, salt, iterated hash.
- `src/auth/sha256.rs` — dependency-free SHA-256.

The host-call rule that matters: **never hold the auth mutex across a host call.** A host call
can fire one of this mod's hooks again, and a wasm mutex taken twice panics and stops the mod.
