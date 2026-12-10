//! The outward side: a user's password presented to a server that names
//! this plugin (ADR-0019 clause 3, amendment 2026-12-04), in this module,
//! which checks it inward.
//!
//! The identity presented is a `password` identity, the user its value and
//! the password its secret: a server names the plugin an account logs in
//! by, in its greeting or a switch, and the transport presents the one
//! identity by the presenter whose form the server names
//! ([`Frame::Plugin`]). The user goes in the protocol's own field, which
//! the transport writes; this answers the nonce, then each step the server
//! asks. The channel the transport says it speaks decides the full path:
//! the password as it is on a protected channel, and in the clear only
//! sealed to the server's RSA key ([`crate::answer`]).

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step, unpresented,
};
use xcore::{Mechanism, SecretKind};

use crate::{PLUGIN, answer, scramble};

/// The plugin, as the MySQL protocol names it in a greeting and a switch.
pub const CACHING_SHA2: Form = Form::new(Frame::Plugin, PLUGIN);

/// A `password` identity presented by `caching_sha2_password`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CachingSha2Presenter;

impl Presenter for CachingSha2Presenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn presents(&self) -> Mechanism {
        mechanism::password()
    }

    fn forms(&self) -> &'static [Form] {
        &[CACHING_SHA2]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != CACHING_SHA2 {
            return Err(unpresented(&self.mechanism(), form));
        }
        let password = identity.held(SecretKind::Password, PLUGIN)?;
        Ok(Box::new(Answering {
            password: Said::from(password.to_string()),
            nonce: None,
            protected: channel.is_protected(),
        }))
    }
}

/// One login: the scramble of the nonce the server sends first, then the
/// answer to each step it asks.
struct Answering {
    password: Said,
    /// The nonce the scramble answered, once it has.
    nonce: Option<Vec<u8>>,
    /// Whether the channel is protected, so the password may go as it is.
    protected: bool,
}

impl Exchange for Answering {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let password = self.password.text()?;
        if self.nonce.is_none() {
            self.nonce = Some(challenge.to_vec());
            return Ok(Step::Send(Said::new(scramble(password, challenge))));
        }
        let nonce = self.nonce.as_deref().unwrap_or_default();
        Ok(match answer(challenge, password, nonce, self.protected)? {
            Some(said) => Step::Send(Said::new(said)),
            None => Step::Done,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FAST_AUTH_SUCCESS, PERFORM_FULL_AUTHENTICATION, REQUEST_PUBLIC_KEY, ServerKey};
    use xcore::{Secret, SecretName};

    const NONCE: &[u8; 20] = b"nonce-nonce-nonce-no";

    fn password(value: &str) -> Secret {
        let name = SecretName::new("party-x.mysql").expect("the secret's name should be valid");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the password should make a secret")
    }

    /// What `exchange` sends for `challenge`, where it sends anything.
    fn sent(exchange: &mut dyn Exchange, challenge: &[u8]) -> Option<Vec<u8>> {
        match exchange
            .step(challenge)
            .expect("each step the server asks should be answered")
        {
            Step::Send(said) => Some(said.bytes().to_vec()),
            Step::Done => None,
        }
    }

    #[test]
    fn in_the_clear_the_full_path_seals_the_password_to_the_servers_key() {
        let held = password("drawn-1");
        let identity = Identity::new("xmip-out", &held);
        let mut exchange = CachingSha2Presenter
            .present(identity, CACHING_SHA2, &Channel::clear())
            .expect("a password identity should be presented in the plugin's form");
        assert_eq!(
            sent(&mut *exchange, NONCE),
            Some(scramble("drawn-1", NONCE))
        );
        assert_eq!(
            sent(&mut *exchange, &[PERFORM_FULL_AUTHENTICATION]),
            Some(vec![REQUEST_PUBLIC_KEY]),
            "never the password as it is"
        );
        let sealed = sent(&mut *exchange, ServerKey::public().as_bytes())
            .expect("the password sealed to the key should be sent");
        assert_eq!(
            ServerKey::open(&sealed, NONCE),
            Some(crate::in_full("drawn-1"))
        );
        assert_eq!(sent(&mut *exchange, &[FAST_AUTH_SUCCESS]), None);
    }

    #[test]
    fn on_a_protected_channel_the_full_path_sends_the_password_as_it_is() {
        let held = password("drawn-2");
        let identity = Identity::new("xmip-out", &held);
        let mut exchange = CachingSha2Presenter
            .present(identity, CACHING_SHA2, &Channel::protected())
            .expect("a password identity should be presented in the plugin's form");
        assert!(sent(&mut *exchange, NONCE).is_some(), "the scramble");
        assert_eq!(
            sent(&mut *exchange, &[PERFORM_FULL_AUTHENTICATION]),
            Some(b"drawn-2\0".to_vec())
        );
        let refused = exchange
            .step(&[9])
            .expect_err("a stranger step should be refused");
        assert!(refused.message.contains(PLUGIN), "{refused}");
        assert!(!refused.message.contains("drawn-2"), "{refused}");
    }

    #[test]
    fn it_presents_a_password_identity_in_its_plugin_form_alone() {
        let held = password("drawn-3");
        let identity = Identity::new("xmip-out", &held);
        let native = Form::new(Frame::Plugin, "mysql_native_password");
        assert!(
            CachingSha2Presenter
                .present(identity, native, &Channel::clear())
                .is_err()
        );
        assert_eq!(CachingSha2Presenter.presents(), mechanism::password());
        assert_eq!(CachingSha2Presenter.mechanism(), crate::mechanism());
        assert_eq!(CachingSha2Presenter.forms(), &[CACHING_SHA2]);
    }
}
