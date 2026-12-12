//! PIN rules and the salted, iterated hash stored for one.
//!
//! A PIN is 6 to 16 printable ASCII characters (space through `~`). It is never stored: an
//! account keeps a random salt and `derive(pin, salt, iterations)`, so a copy of the world's
//! data file does not reveal anyone's PIN.

use super::sha256::Sha256;

/// Shortest PIN a player may choose.
pub const MIN_LEN: usize = 6;
/// Longest PIN a player may choose; the dialogs' text inputs also stop at this.
pub const MAX_LEN: usize = 16;
/// Iterations for a newly set PIN. Kept small: the hash runs inside a wasm hook, whose
/// budget is about 100 ms. An account stores its own count.
pub const ITERATIONS: u32 = 1_000;
/// A hard cap when reading an account from disk, so a damaged or hostile file can't make a
/// login spin for minutes.
pub const MAX_ITERATIONS: u32 = 4_000;

/// Whether `pin` is a PIN this mod accepts: 6 to 16 printable ASCII characters.
pub fn valid(pin: &str) -> bool {
    let bytes = pin.as_bytes();
    (MIN_LEN..=MAX_LEN).contains(&bytes.len())
        && bytes.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

/// The stored value for `pin`: SHA-256, salted and repeated `iterations` times.
///
/// The construction is deliberately simple and versioned by [`ITERATIONS`] being stored with
/// each account:
///
/// ```text
/// d[0] = SHA256("easy_auth pin v1\0" || salt || pin)
/// d[n] = SHA256(d[n-1] || salt || n (big endian) || pin)
/// stored = d[iterations]
/// ```
pub fn derive(pin: &str, salt: &[u8; 16], iterations: u32) -> [u8; 32] {
    let rounds = iterations.clamp(1, MAX_ITERATIONS);

    let mut hasher = Sha256::new();
    hasher.update(b"easy_auth pin v1\0");
    hasher.update(salt);
    hasher.update(pin.as_bytes());
    let mut digest = hasher.finish();

    let mut round = 0u32;
    while round < rounds {
        let mut hasher = Sha256::new();
        hasher.update(&digest);
        hasher.update(salt);
        hasher.update(&round.to_be_bytes());
        hasher.update(pin.as_bytes());
        digest = hasher.finish();
        round += 1;
    }
    digest
}

/// A constant-time equality check for a digest, so a wrong PIN cannot be narrowed down by
/// timing. The lengths are always 32 here; a different length is simply not equal.
pub fn same_digest(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

/// A fresh 16-byte salt. It need not be secret, only unique per account: the UUID, the server
/// clock and a counter persisted with the data file together make it so. SplitMix64 spreads
/// them; the result is stable and dependency-free.
pub fn new_salt(uuid: u128, clock: u64, counter: u64) -> [u8; 16] {
    let mut state = (uuid as u64)
        ^ ((uuid >> 64) as u64).rotate_left(29)
        ^ clock.rotate_left(17)
        ^ counter.wrapping_mul(0x9e37_79b9_7f4a_7c15);

    let mut salt = [0u8; 16];
    for chunk in salt.chunks_mut(8) {
        state = split_mix64(state);
        chunk.copy_from_slice(&state.to_le_bytes()[..chunk.len()]);
    }
    salt
}

fn split_mix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// `bytes` as lowercase hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The bytes `text` spells in hexadecimal, or `None` for an odd length, a non-hex character or
/// input longer than `limit` bytes.
pub fn unhex(text: &str, limit: usize) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || text.len() / 2 > limit {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let high = nibble(bytes[i])?;
        let low = nibble(bytes[i + 1])?;
        out.push((high << 4) | low);
        i += 2;
    }
    Some(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rules_are_six_to_sixteen_printable_ascii() {
        assert!(!valid(""));
        assert!(!valid("12345"));
        assert!(valid("123456"));
        assert!(valid("1234567890123456"));
        assert!(!valid("12345678901234567"));
        assert!(valid(" ~!@#$%^&*()_+{}"));
        assert!(!valid("abcdef\n"));
        assert!(!valid("pässword"));
        assert!(!valid("abcdef\t"));
    }

    #[test]
    fn the_same_pin_and_salt_give_the_same_digest() {
        let salt = new_salt(7, 11, 13);
        assert_eq!(derive("correct horse", &salt, 20), derive("correct horse", &salt, 20));
        assert!(!same_digest(
            &derive("correct horse", &salt, 20),
            &derive("correct horsE", &salt, 20)
        ));
    }

    #[test]
    fn a_different_salt_gives_a_different_digest() {
        let a = derive("123456", &new_salt(1, 2, 3), 20);
        let b = derive("123456", &new_salt(1, 2, 4), 20);
        assert!(!same_digest(&a, &b));
    }

    #[test]
    fn salts_differ_by_uuid_clock_and_counter() {
        assert_ne!(new_salt(1, 2, 3), new_salt(2, 2, 3));
        assert_ne!(new_salt(1, 2, 3), new_salt(1, 3, 3));
        assert_ne!(new_salt(1, 2, 3), new_salt(1, 2, 4));
    }

    #[test]
    fn hex_round_trips() {
        let bytes = [0u8, 1, 15, 16, 127, 128, 254, 255];
        assert_eq!(hex(&bytes), "00010f107f80feff");
        assert_eq!(unhex(&hex(&bytes), 8), Some(bytes.to_vec()));
        assert_eq!(unhex("0", 8), None);
        assert_eq!(unhex("zz", 8), None);
        assert_eq!(unhex("0001", 1), None);
    }
}
