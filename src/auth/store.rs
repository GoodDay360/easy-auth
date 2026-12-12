//! Reading and writing the world's `state.txt`: accounts, sessions and the server clock.
//!
//! The mod keeps its data in the save, not in the game folder:
//! `<world>/horizon-mod-data/easy_auth/state.txt` (Horizon's `world_data_files`). It is copied,
//! backed up and deleted with the world, and a wasm mod can reach nothing else.
//!
//! The format is one tab-separated record per line, versioned by the first line:
//!
//! ```text
//! easy_auth\t1
//! clock\t<server ticks>
//! next\t<next salt counter>
//! account\t<uuid:32 hex>\t<name>\t<salt:32 hex>\t<hash:64 hex>\t<iterations>\t<created ms>\t<updated ms>
//! session\t<uuid:32 hex>\t<ip or ->\t<last seen ms>
//! ```
//!
//! A file that does not start with the version line, or that has a record this version does not
//! know, is still read for what it can give but is marked **not writable**: the mod never
//! overwrites data it did not understand.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use mod_api::{ConfigFileError, ConfigFiles, ConfigPath};

use super::pin;

/// The file under the world's `horizon-mod-data/easy_auth/`.
pub const FILE: &str = "state.txt";
/// A one-file wall clock: written and then read back through its modification time, because a
/// wasm mod has no system clock of its own.
pub const CLOCK_FILE: &str = "clock.dat";
/// The header every state file begins with. The `1` is the format version this mod writes.
const HEADER: &str = "easy_auth\t1";

/// A value that changes on every clock read, so a filesystem cannot treat the write as a no-op
/// and leave the modification time in the past.
static CLOCK_NONCE: AtomicU64 = AtomicU64::new(1);

/// One registered player. The PIN itself is not here, only its salt and hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The player's name when the PIN was last set, for admins reading the file.
    pub name: String,
    pub salt: [u8; 16],
    pub hash: [u8; 32],
    pub iterations: u32,
    pub created: u64,
    pub updated: u64,
}

/// An IP remembered for one account: what lets a reconnect skip the PIN for a while.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// The address `PlayerRef::address` gave, or `"local"` for a connectionless owner.
    pub ip: String,
    /// When it was last refreshed, in milliseconds since the Unix epoch. The mod gets this
    /// from [`now_millis`], not from a system clock; sessions older than the limit are ignored.
    pub last_seen: u64,
}

/// The current wall-clock time, in milliseconds since the Unix epoch, or `None` when the
/// platform does not report file times.
///
/// The write is deliberately tiny and its content changes every call; only the modification
/// time of [`CLOCK_FILE`] is used.
pub fn now_millis(files: &dyn ConfigFiles) -> Option<u64> {
    let path = ConfigPath::new(CLOCK_FILE).ok()?;
    let nonce = CLOCK_NONCE.fetch_add(1, Ordering::Relaxed);
    files.write(&path, &nonce.to_le_bytes()).ok()?;
    let stat = files.stat(&path).ok()??;
    (stat.modified_millis > 0).then_some(stat.modified_millis)
}

/// A state file read into memory.
pub struct Loaded {
    pub accounts: BTreeMap<u128, Account>,
    pub sessions: BTreeMap<u128, Session>,
    pub clock: u64,
    pub next_salt: u64,
    /// False when the file had records this version did not understand: reads are safe, writes
    /// are not.
    pub writable: bool,
    /// A short description of what was wrong, for the operator's log/file.
    pub problem: Option<String>,
}

impl Loaded {
    fn empty() -> Self {
        Self {
            accounts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            clock: 0,
            next_salt: 0,
            writable: true,
            problem: None,
        }
    }
}

fn path() -> ConfigPath {
    // A constant name: this can only fail if the API's path rules change under the mod.
    ConfigPath::new(FILE).expect("state.txt is a valid data-file path")
}

/// Reads the world's state file. A missing file is an empty state; any other read error is
/// returned as text so the caller can show the storage error and retry.
pub fn load(files: &dyn ConfigFiles) -> Result<Loaded, String> {
    match files.read(&path()) {
        Ok(bytes) => parse(&bytes),
        Err(ConfigFileError::NotFound) => Ok(Loaded::empty()),
        Err(error) => Err(format!("could not read {FILE}: {error}")),
    }
}

/// Writes the whole state file, atomically as the file service promises.
pub fn write(files: &dyn ConfigFiles, bytes: &[u8]) -> Result<(), String> {
    files
        .write(&path(), bytes)
        .map_err(|error| format!("could not write {FILE}: {error}"))
}

/// `accounts`, `sessions`, `clock` and `next_salt` as the bytes of a state file.
pub fn serialize(
    accounts: &BTreeMap<u128, Account>,
    sessions: &BTreeMap<u128, Session>,
    clock: u64,
    next_salt: u64,
) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    let _ = writeln!(out, "clock\t{clock}");
    let _ = writeln!(out, "next\t{next_salt}");
    for (uuid, account) in accounts {
        let _ = writeln!(
            out,
            "account\t{uuid:032x}\t{}\t{}\t{}\t{}\t{}\t{}",
            clean(&account.name),
            pin::hex(&account.salt),
            pin::hex(&account.hash),
            account.iterations,
            account.created,
            account.updated,
        );
    }
    for (uuid, session) in sessions {
        let _ = writeln!(
            out,
            "session\t{uuid:032x}\t{}\t{}",
            if session.ip.is_empty() {
                "-".to_owned()
            } else {
                clean(&session.ip)
            },
            session.last_seen,
        );
    }
    out.into_bytes()
}

/// A field that can never break a tab-separated line.
fn clean(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() || ch == '\t' { '_' } else { ch })
        .take(128)
        .collect()
}

fn parse(bytes: &[u8]) -> Result<Loaded, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "state file is not UTF-8".to_owned())?;
    if text.trim().is_empty() {
        return Ok(Loaded::empty());
    }

    let mut loaded = Loaded::empty();
    let mut lines = text.lines();
    let first = lines
        .find_map(|line| {
            let line = line.trim_end_matches('\r').trim();
            (!line.is_empty() && !line.starts_with('#')).then_some(line)
        })
        .ok_or_else(|| "state file is empty".to_owned())?;
    if first != HEADER {
        return Err(format!(
            "unrecognized state file header {first:?}; expected {HEADER:?}"
        ));
    }

    for raw in lines {
        let line = raw.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let understood = match fields.first().copied() {
            Some("clock") => {
                if let [_, value] = fields.as_slice()
                    && let Ok(clock) = value.parse::<u64>()
                {
                    loaded.clock = clock;
                    true
                } else {
                    false
                }
            }
            Some("next") => {
                if let [_, value] = fields.as_slice()
                    && let Ok(next) = value.parse::<u64>()
                {
                    loaded.next_salt = next;
                    true
                } else {
                    false
                }
            }
            Some("account") => parse_account(&fields, &mut loaded),
            Some("session") => parse_session(&fields, &mut loaded),
            _ => false,
        };
        if !understood {
            loaded.writable = false;
            if loaded.problem.is_none() {
                loaded.problem = Some(format!("ignored a record this version does not know: {line}"));
            }
        }
    }

    Ok(loaded)
}

fn parse_account(fields: &[&str], loaded: &mut Loaded) -> bool {
    let [_, uuid, name, salt, hash, iterations, created, updated] = fields else {
        return false;
    };
    let Some(uuid) = parse_uuid(uuid) else {
        return false;
    };
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return false;
    }
    let Some(salt) = pin::unhex(salt, 64).filter(|salt| salt.len() == 16) else {
        return false;
    };
    let Some(hash) = pin::unhex(hash, 64).filter(|hash| hash.len() == 32) else {
        return false;
    };
    let Ok(iterations) = iterations.parse::<u32>() else {
        return false;
    };
    if iterations == 0 || iterations > pin::MAX_ITERATIONS {
        return false;
    }
    let Ok(created) = created.parse::<u64>() else {
        return false;
    };
    let Ok(updated) = updated.parse::<u64>() else {
        return false;
    };
    let mut salt_bytes = [0u8; 16];
    salt_bytes.copy_from_slice(&salt);
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&hash);

    if loaded.accounts.contains_key(&uuid) {
        loaded.writable = false;
        loaded.problem = Some(format!("duplicate account {uuid:032x}; kept the last"));
    }
    loaded.accounts.insert(
        uuid,
        Account {
            name: name.to_owned(),
            salt: salt_bytes,
            hash: hash_bytes,
            iterations,
            created,
            updated,
        },
    );
    true
}

fn parse_session(fields: &[&str], loaded: &mut Loaded) -> bool {
    let [_, uuid, ip, last_seen] = fields else {
        return false;
    };
    let Some(uuid) = parse_uuid(uuid) else {
        return false;
    };
    let ip = if *ip == "-" {
        String::new()
    } else {
        (*ip).to_owned()
    };
    if ip.chars().count() > 128 || ip.chars().any(char::is_control) {
        return false;
    }
    let Ok(last_seen) = last_seen.parse::<u64>() else {
        return false;
    };
    if loaded.sessions.contains_key(&uuid) {
        loaded.writable = false;
        loaded.problem = Some(format!("duplicate session {uuid:032x}; kept the last"));
    }
    loaded.sessions.insert(uuid, Session { ip, last_seen });
    true
}

fn parse_uuid(text: &str) -> Option<u128> {
    if text.len() != 32 {
        return None;
    }
    u128::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> Account {
        Account {
            name: "Tester".to_owned(),
            salt: [1; 16],
            hash: [2; 32],
            iterations: 20,
            created: 3,
            updated: 4,
        }
    }

    #[test]
    fn round_trip() {
        let mut accounts = BTreeMap::new();
        accounts.insert(0x1234u128, account());
        let mut sessions = BTreeMap::new();
        sessions.insert(
            0x1234u128,
            Session {
                ip: "203.0.113.7".to_owned(),
                last_seen: 99,
            },
        );
        let bytes = serialize(&accounts, &sessions, 42, 7);
        let loaded = parse(&bytes).expect("parses");
        assert!(loaded.writable);
        assert_eq!(loaded.clock, 42);
        assert_eq!(loaded.next_salt, 7);
        assert_eq!(loaded.accounts[&0x1234], account());
        assert_eq!(loaded.sessions[&0x1234].ip, "203.0.113.7");
        assert_eq!(loaded.sessions[&0x1234].last_seen, 99);
    }

    #[test]
    fn missing_file_is_empty_and_writable() {
        let loaded = parse(b"").expect("empty parses");
        assert!(loaded.writable);
        assert!(loaded.accounts.is_empty());
        assert_eq!(loaded.clock, 0);
    }

    #[test]
    fn a_future_or_foreign_file_is_read_but_never_overwritten() {
        let loaded = parse(b"easy_auth\t1\nclock\t5\nfuture\tsomething\n").expect("parses");
        assert_eq!(loaded.clock, 5);
        assert!(!loaded.writable);
        assert!(loaded.problem.is_some());
    }

    #[test]
    fn a_wrong_header_is_refused() {
        assert!(parse(b"other\t1\nclock\t5\n").is_err());
    }

    #[test]
    fn a_broken_account_is_skipped_and_blocks_writing() {
        let loaded =
            parse(b"easy_auth\t1\naccount\tx\tTester\t00\t00\t20\t0\t0\n").expect("parses");
        assert!(loaded.accounts.is_empty());
        assert!(!loaded.writable);
    }

    #[test]
    fn the_local_session_uses_a_dash() {
        let mut sessions = BTreeMap::new();
        sessions.insert(
            1,
            Session {
                ip: String::new(),
                last_seen: 2,
            },
        );
        let bytes = serialize(&BTreeMap::new(), &sessions, 0, 0);
        assert!(String::from_utf8(bytes).unwrap().contains("session\t00000000000000000000000000000001\t-\t2"));
        let loaded = parse(&String::from_utf8(serialize(&BTreeMap::new(), &sessions, 0, 0)).unwrap().into_bytes()).unwrap();
        assert_eq!(loaded.sessions[&1].ip, "");
    }
}
