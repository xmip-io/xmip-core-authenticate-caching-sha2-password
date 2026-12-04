//! The inward side a far end steps a `caching_sha2_password` login through
//! (`authenticate::admit`), as a MySQL server does.
//!
//! The first answer is a scramble. Where the server's [`Cache`] holds the
//! account, the scramble is the claim: this mechanism's, its proof the
//! nonce and the answer in hexadecimal ([`NONCE`], [`ANSWER`]), checked by
//! a [`CachingSha2Authenticator`] over the same cache; once the gates
//! passed it, [`FAST_AUTH_SUCCESS`] goes back last. Where the cache does not
//! hold it, [`PERFORM_FULL_AUTHENTICATION`] is asked, and the password
//! arrives in full: as it is on a protected channel, sealed to the
//! server's key in the clear ([`ServerKey`]), the key sent first where the
//! client asks for it. The password is a `password` claim, which the gates
//! ask the store about as every password is asked; once they passed it,
//! the account is cached, so its next login takes the fast path. An empty
//! answer is an account without a password, claimed as one.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use authenticate::admit::{Claim, Claiming, Inward, Opening};
use authenticate::mechanism as catalog;
use authenticate::{AuthenticateError, Authenticator};
use codec::hex;
use context::Verified;
use identify::Presented;
use identify::evidence::PASSWORD;
use xcore::Mechanism;
use xcore::lock::Locked;

use crate::{
    FAST_AUTH_SUCCESS, PERFORM_FULL_AUTHENTICATION, PLUGIN, REQUEST_PUBLIC_KEY, ServerKey, held,
    mechanism, proves,
};

/// The proof a fast-path claim carries the nonce under, in hexadecimal.
pub const NONCE: &str = "caching-sha2-password.nonce";
/// The proof a fast-path claim carries the scramble under, in hexadecimal.
pub const ANSWER: &str = "caching-sha2-password.answer";

/// The server's account cache: each account a full login proved since it
/// started, by what it holds of the password ([`held`]). Shared by the
/// inward side and the gate that checks its claims, as a server's clients
/// share its cache.
#[derive(Default)]
pub struct Cache {
    held: Mutex<HashMap<String, [u8; 32]>>,
}

impl Cache {
    /// Whether `user` logged in fully since the cache was made.
    #[must_use]
    pub fn holds(&self, user: &str) -> bool {
        self.held.locked().contains_key(user)
    }

    /// Whether `response`, `user`'s first answer to `nonce`, proves the
    /// password the cache holds for `user`; never where it holds none.
    #[must_use]
    pub fn proves(&self, user: &str, nonce: &[u8], response: &[u8]) -> bool {
        self.held
            .locked()
            .get(user)
            .is_some_and(|held| proves(held, nonce, response))
    }

    /// Hold `user` by `hash`, what a passed full login proved.
    fn hold(&self, user: &str, hash: [u8; 32]) {
        self.held.locked().insert(user.to_string(), hash);
    }
}

/// The users alone: what is held of a password is never printed.
impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.held.locked();
        f.debug_tuple("Cache")
            .field(&held.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The plugin's inward side over a server's cache.
#[derive(Clone, Debug, Default)]
pub struct CachingSha2Inward {
    cache: Arc<Cache>,
}

impl CachingSha2Inward {
    /// Over `cache`, the one its [`CachingSha2Authenticator`] checks with.
    #[must_use]
    pub const fn new(cache: Arc<Cache>) -> Self {
        Self { cache }
    }
}

impl Inward for CachingSha2Inward {
    fn names(&self) -> &'static [&'static str] {
        &[PLUGIN]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == PLUGIN).then(|| {
            Box::new(Answering {
                cache: Arc::clone(&self.cache),
                user: opening.user.map(str::to_string),
                nonce: opening.nonce.map(<[u8]>::to_vec),
                protected: opening.channel.is_protected(),
                stage: Stage::Scramble,
            }) as Box<dyn Claiming>
        })
    }
}

/// Where one client's login stands.
enum Stage {
    /// Its first answer is awaited.
    Scramble,
    /// The full path was asked for: the password, or a request for the key.
    Full,
    /// The key was sent: the sealed password is awaited.
    Sealed,
    /// A fast-path claim was made.
    Fast,
    /// A password claim was made, what it holds of the password cached once
    /// the gates passed it; nothing where it was empty.
    Claimed(Option<[u8; 32]>),
}

/// One client's login at the far end.
struct Answering {
    cache: Arc<Cache>,
    user: Option<String>,
    nonce: Option<Vec<u8>>,
    protected: bool,
    stage: Stage,
}

impl Answering {
    /// The password `sent` in full, NUL ended, a `password` claim.
    fn in_full(&mut self, user: String, sent: &[u8]) -> Result<Claim, AuthenticateError> {
        let sent = sent.strip_suffix(&[0]).unwrap_or(sent);
        let password = core::str::from_utf8(sent)
            .map_err(|_| AuthenticateError::new(format!("the {PLUGIN} password is not UTF-8")))?;
        self.stage = Stage::Claimed((!password.is_empty()).then(|| held(password)));
        Ok(Claim::Presented(
            Presented::passed(catalog::password(), user).with_proof(PASSWORD, password),
        ))
    }
}

impl Claiming for Answering {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let (Some(user), Some(nonce)) = (self.user.clone(), self.nonce.clone()) else {
            return Err(AuthenticateError::new(format!(
                "{PLUGIN} is opened with the user and the nonce its handshake settled, and \
                 this far end gave none"
            )));
        };
        match self.stage {
            Stage::Scramble if response.is_empty() => self.in_full(user, response),
            Stage::Scramble if self.cache.holds(&user) => {
                self.stage = Stage::Fast;
                Ok(Claim::Presented(
                    Presented::passed(mechanism(), user)
                        .with_proof(NONCE, hex::encode(&nonce))
                        .with_proof(ANSWER, hex::encode(response)),
                ))
            }
            Stage::Scramble => {
                self.stage = Stage::Full;
                Ok(Claim::Challenge(vec![PERFORM_FULL_AUTHENTICATION]))
            }
            Stage::Full if self.protected => self.in_full(user, response),
            Stage::Full if response == [REQUEST_PUBLIC_KEY] => {
                self.stage = Stage::Sealed;
                Ok(Claim::Challenge(ServerKey::public().as_bytes().to_vec()))
            }
            Stage::Full | Stage::Sealed => {
                let opened = ServerKey::open(response, &nonce).ok_or_else(|| {
                    AuthenticateError::new(format!(
                        "the {PLUGIN} password reached this far end in the clear and not \
                         sealed to its key"
                    ))
                })?;
                self.in_full(user, &opened)
            }
            Stage::Fast | Stage::Claimed(_) => Err(AuthenticateError::new(format!(
                "the {PLUGIN} client spoke after its claim"
            ))),
        }
    }

    fn last(&mut self) -> Vec<u8> {
        match self.stage {
            Stage::Fast => vec![FAST_AUTH_SUCCESS],
            Stage::Claimed(Some(hash)) => {
                if let Some(user) = &self.user {
                    self.cache.hold(user, hash);
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }
}

/// The gate a fast-path claim passes: its scramble checked against the
/// server's cache.
#[derive(Clone, Debug, Default)]
pub struct CachingSha2Authenticator {
    cache: Arc<Cache>,
}

impl CachingSha2Authenticator {
    /// Over `cache`, the one its [`CachingSha2Inward`] fills.
    #[must_use]
    pub const fn new(cache: Arc<Cache>) -> Self {
        Self { cache }
    }
}

impl Authenticator for CachingSha2Authenticator {
    fn mechanism(&self) -> Mechanism {
        mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let proof = |name: &str| {
            presented
                .proof(name)
                .and_then(|digits| hex::decode(digits).ok())
                .ok_or_else(|| {
                    AuthenticateError::new(format!("the {PLUGIN} claim carries no {name}"))
                })
        };
        let (nonce, answer) = (proof(NONCE)?, proof(ANSWER)?);
        Ok(if self.cache.proves(&presented.value, &nonce, &answer) {
            Verified::Proven
        } else {
            Verified::Refused
        })
    }
}

#[cfg(test)]
mod tests;
