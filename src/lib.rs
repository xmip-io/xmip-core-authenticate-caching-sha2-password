#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by `caching_sha2_password`, MySQL's login plugin since 8.0
//! and its only one since 9.0, which removed `mysql_native_password`. Both
//! directions: what a client presents at each step, and the cache, key and
//! checks of the server it logs in to.
//!
//! **The fast path.** The first answer is `SHA256(password) XOR
//! SHA256(SHA256(SHA256(password)) + nonce)` ([`scramble`]). A server that
//! holds the account's `SHA256(SHA256(password))` in its cache checks it
//! and says so with [`FAST_AUTH_SUCCESS`]; the OK follows.
//!
//! **The full path.** A server whose cache does not hold the account (the
//! first login after it started, or after `FLUSH PRIVILEGES`) asks for
//! [`PERFORM_FULL_AUTHENTICATION`], and the password itself must reach it
//! unread on the way. Under TLS the client sends it as it is, NUL ended
//! ([`in_full`]). In the clear it asks for the server's RSA public key
//! ([`REQUEST_PUBLIC_KEY`]) and sends the NUL-ended password masked by XOR
//! with the nonce, encrypted to that key with OAEP padding over SHA-1, as
//! MySQL pads ([`seal`]). A key asked for in the clear can be swapped on
//! the way by whoever could read the password otherwise; TLS is the answer
//! to that, as MySQL's own `--get-server-public-key` documents.
//!
//! The mechanism in its own module, both directions (the owner,
//! 2026-12-04: *Each authentication should be in its module aka repo*):
//! outward, a `password` identity presented by this plugin
//! ([`CachingSha2Presenter`], through `authenticate::present`); inward, a
//! client's steps claimed for the gates ([`CachingSha2Inward`], through
//! `authenticate::admit`): a scramble the server's [`Cache`] holds the
//! account for, checked by [`CachingSha2Authenticator`], or the password in
//! full, a `password` claim the gates ask the store about as every password
//! is asked, cached once they passed it. The packets each step travels in
//! are the MySQL protocol's, which `xmip-core-library-mariadb` writes and
//! reads, and a transport reaches this module only through the capability's
//! seams, handed in by the build.

use std::sync::LazyLock;

use authenticate::AuthenticateError;
use authenticate::zeroed::Zeroizing;
use codec::digest::{Sha256, sha256};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use rsa::{Oaep, PrivateKey, PublicKey};
use xcore::{Assurance, IdentityClass, Layer, Mechanism};

pub mod admit;
pub mod present;

pub use admit::{Cache, CachingSha2Authenticator, CachingSha2Inward};
pub use present::CachingSha2Presenter;

/// The plugin's name on the wire.
pub const PLUGIN: &str = "caching_sha2_password";
/// The client asks for the server's public key.
pub const REQUEST_PUBLIC_KEY: u8 = 0x02;
/// The server found the account in its cache and the answer right.
pub const FAST_AUTH_SUCCESS: u8 = 0x03;
/// The server wants the password itself.
pub const PERFORM_FULL_AUTHENTICATION: u8 = 0x04;
/// The size of the server's key, as a MySQL server generates its own.
const KEY_BITS: usize = 2048;

/// The mechanism, declared by this module, which implements it: a secret
/// both sides hold, proved by whoever opened the connection.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "caching-sha2-password",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// `password` scrambled with `nonce`, the client's first answer; empty for
/// an empty password.
#[must_use]
pub fn scramble(password: &str, nonce: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    // SHA256(password) passes the fast path as the password does:
    // overwritten as it is dropped.
    let first = Zeroizing::new(sha256(password.as_bytes()));
    let mut third = Sha256::new();
    third.update(&sha256(first.as_slice()));
    third.update(nonce);
    let third = third.finish();
    first.iter().zip(third.iter()).map(|(a, b)| a ^ b).collect()
}

/// `password` in full, NUL ended: what a client sends under TLS, and what
/// comes out of the RSA envelope in the clear.
#[must_use]
pub fn in_full(password: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(password.len().saturating_add(1));
    bytes.extend_from_slice(password.as_bytes());
    bytes.push(0);
    bytes
}

/// `bytes` masked by XOR with `nonce`, cycled: the password in full as it
/// goes inside the RSA envelope, and as it comes out again. An empty nonce
/// leaves them as they are.
fn masked(bytes: &[u8], nonce: &[u8]) -> Vec<u8> {
    if nonce.is_empty() {
        return bytes.to_vec();
    }
    bytes
        .iter()
        .zip(nonce.iter().cycle())
        .map(|(a, b)| a ^ b)
        .collect()
}

/// `password` for the server holding the public key `pem`: in full, masked
/// with `nonce` and encrypted to the key with OAEP over SHA-1.
///
/// # Errors
/// Where `pem` is not an RSA public key, or the password is too long for
/// the key.
pub fn seal(pem: &[u8], password: &str, nonce: &[u8]) -> Result<Vec<u8>, AuthenticateError> {
    let text = str::from_utf8(pem)
        .map_err(|cause| {
            AuthenticateError::new(format!("the server's public key is not text: {cause}"))
        })?
        .trim_end_matches('\0');
    let key = PublicKey::from_public_key_pem(text)
        .or_else(|_| PublicKey::from_pkcs1_pem(text))
        .map_err(|e| AuthenticateError::new(format!("the server's public key: {e}")))?;
    // The password in full, and masked, overwritten as each is dropped.
    let whole = Zeroizing::new(in_full(password));
    let clear = Zeroizing::new(masked(whole.as_slice(), nonce));
    key.encrypt(&mut Random, Oaep::<sha1::Sha1>::new(), clear.as_slice())
        .map_err(|e| AuthenticateError::new(format!("encrypting the password: {e}")))
}

/// What a client sends back when the server asks `asked` after its first
/// answer, or `None` where it waits for the server's verdict: nothing after
/// a fast success; the password in full on a `protected` channel, TLS; a
/// request for the server's key in the clear; and the password sealed to
/// the key the server sent. The password goes as it is on a protected
/// channel alone, and in the clear only inside the server's RSA key.
///
/// # Errors
/// Where the server asks for a step this plugin does not know, or sends a
/// key the password cannot be sealed to.
pub fn answer(
    asked: &[u8],
    password: &str,
    nonce: &[u8],
    protected: bool,
) -> Result<Option<Vec<u8>>, AuthenticateError> {
    match asked {
        [FAST_AUTH_SUCCESS] => Ok(None),
        [PERFORM_FULL_AUTHENTICATION] if protected => Ok(Some(in_full(password))),
        [PERFORM_FULL_AUTHENTICATION] => Ok(Some(vec![REQUEST_PUBLIC_KEY])),
        pem if pem.starts_with(b"-----BEGIN") => seal(pem, password, nonce).map(Some),
        other => Err(AuthenticateError::new(format!(
            "{PLUGIN} does not know the server's {} byte step",
            other.len()
        ))),
    }
}

/// What a server's cache holds of `password`: `SHA256(SHA256(password))`.
#[must_use]
pub fn held(password: &str) -> [u8; 32] {
    sha256(&sha256(password.as_bytes()))
}

/// Whether `response`, a client's first answer to `nonce`, proves the
/// password a cache holds as `held` ([`held`]): `SHA256(password)`
/// recovered from the answer and hashed once more, compared in constant
/// time.
#[must_use]
pub fn proves(held: &[u8; 32], nonce: &[u8], response: &[u8]) -> bool {
    if response.len() != held.len() {
        return false;
    }
    let mut salted = Sha256::new();
    salted.update(held);
    salted.update(nonce);
    // The answer is the digest's length, checked above, so every byte of
    // the salted digest is paired. What is recovered is SHA256(password),
    // overwritten as it is dropped.
    let mut recovered = Zeroizing::new(salted.finish());
    for (byte, answered) in recovered.iter_mut().zip(response) {
        *byte ^= answered;
    }
    codec::constant_time::equal(&sha256(recovered.as_slice()), held)
}

/// The server's key: made in this process once, the PEM of its public half
/// what a client in the clear asks for.
#[derive(Debug)]
pub struct ServerKey;

impl ServerKey {
    /// The key made now where it is not yet: what a server does before a
    /// client can reach it. Made on a client's request instead, a 2048-bit
    /// key on a loaded machine outlasted the loopback's two seconds while
    /// the clients of one pair's rounds waited for it (the System Tests,
    /// 2026-11-13).
    ///
    /// # Panics
    ///
    /// Where RSA cannot make the key, which never happens; [`Self::public`]
    /// and [`Self::open`] make it as well where it is not made yet.
    pub fn ready() {
        Self::key();
    }

    /// The public half, as PEM: what the server sends a client that asks
    /// for it with [`REQUEST_PUBLIC_KEY`].
    #[must_use]
    pub fn public() -> &'static str {
        &Self::key().1
    }

    /// The password in full that `sealed` carries, masked with `nonce` as
    /// [`seal`] masked it; `None` where the key does not open it.
    #[must_use]
    pub fn open(sealed: &[u8], nonce: &[u8]) -> Option<Vec<u8>> {
        let (private, _) = Self::key();
        private
            .decrypt_blinded(&mut Random, Oaep::<sha1::Sha1>::new(), sealed)
            .ok()
            .map(|opened| masked(&opened, nonce))
    }

    /// The key this process's servers hold, made once, by [`Self::ready`]
    /// or the first time a client in the clear asks for it.
    ///
    /// # Panics
    ///
    /// Where RSA refuses to make a key of [`KEY_BITS`] from a source that
    /// never fails, or to write its public half as PEM: neither happens.
    fn key() -> &'static (PrivateKey, String) {
        #[expect(
            clippy::expect_used,
            reason = "a 2048-bit key from a source that never fails, and its PEM, are made \
                      once before any client: an invariant, not an outcome"
        )]
        static KEY: LazyLock<(PrivateKey, String)> = LazyLock::new(|| {
            let private = PrivateKey::new(&mut Random, KEY_BITS)
                .expect("an RSA key should be made from the operating system's random source");
            let public = PublicKey::from(&private)
                .to_public_key_pem(LineEnding::LF)
                .expect("the public half should write as PEM");
            (private, public)
        });
        &KEY
    }
}

/// The operating system's random source, as RSA draws from it: a source
/// that never fails (`rand_core` 0.10's `TryRng` with the never type `!`
/// as its error, which makes it a `CryptoRng` as well).
struct Random;

impl rsa::rand_core::TryRng for Random {
    type Error = !;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(codec::random::array()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(codec::random::array()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        codec::random::fill(dest);
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for Random {}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &[u8; 20] = b"nonce-nonce-nonce-no";

    #[test]
    fn the_scramble_is_the_documented_one() {
        let nonce: Vec<u8> = (1..=20).collect();
        let scrambled = scramble("secret", &nonce);
        assert_eq!(scrambled.len(), 32);
        let first = sha256(b"secret");
        let mut salted = sha256(&sha256(b"secret")).to_vec();
        salted.extend_from_slice(&nonce);
        let third = sha256(&salted);
        let expected: Vec<u8> = first.iter().zip(third.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(scrambled, expected);
        assert_eq!(scramble("", &nonce), [] as [u8; 0]);
        assert_ne!(scramble("secret", &[0; 20]), scrambled, "another nonce");
    }

    #[test]
    fn the_password_goes_masked_inside_the_servers_key_and_comes_out_whole() {
        ServerKey::ready();
        let sealed = seal(
            ServerKey::public().as_bytes(),
            "a password longer than its nonce",
            NONCE,
        )
        .expect("the password should seal to the server's key");
        assert_eq!(
            ServerKey::open(&sealed, NONCE).expect("the server's key should open its envelope"),
            b"a password longer than its nonce\0"
        );
        assert_ne!(
            ServerKey::open(&sealed, b"another-nonce-entire"),
            Some(in_full("a password longer than its nonce")),
            "unmasked with another nonce"
        );
        assert_eq!(ServerKey::open(b"not sealed", NONCE), None);
        assert!(seal(b"-----BEGIN nothing", "x", NONCE).is_err());
    }

    #[test]
    fn each_step_the_server_asks_for_is_answered_and_a_stranger_refused() {
        let step = |asked: &[u8], protected| answer(asked, "secret", NONCE, protected);
        let known = "a step the plugin knows should be answered";
        assert_eq!(step(&[FAST_AUTH_SUCCESS], false).expect(known), None);
        assert_eq!(
            step(&[PERFORM_FULL_AUTHENTICATION], true).expect(known),
            Some(b"secret\0".to_vec())
        );
        assert_eq!(
            step(&[PERFORM_FULL_AUTHENTICATION], false).expect(known),
            Some(vec![REQUEST_PUBLIC_KEY])
        );
        let sealed = step(ServerKey::public().as_bytes(), false)
            .expect("the password should seal to the server's key")
            .expect("the sealed password should be sent");
        assert_eq!(ServerKey::open(&sealed, NONCE), Some(in_full("secret")));
        let refused = step(&[9], false).expect_err("a stranger step should be refused");
        assert!(refused.message.contains(PLUGIN), "{refused}");
    }

    #[test]
    fn what_a_cache_holds_proves_the_scramble_without_the_password() {
        let secret = held("secret");
        assert_eq!(secret, sha256(&sha256(b"secret")));
        assert!(proves(&secret, NONCE, &scramble("secret", NONCE)));
        assert!(!proves(&secret, NONCE, &scramble("wrong", NONCE)));
        assert!(!proves(
            &secret,
            b"another-nonce-entire",
            &scramble("secret", NONCE)
        ));
        assert!(!proves(&secret, NONCE, &[]), "no answer");
    }

    #[test]
    fn the_mechanism_is_declared_here_as_a_shared_secret_that_authenticates() {
        let declared = mechanism();
        assert_eq!(declared.name(), "caching-sha2-password");
        assert_eq!(declared.class(), IdentityClass::SharedSecret);
        assert_eq!(declared.layer(), Layer::Transport);
        assert!(declared.authenticates());
    }
}
