use authenticate::admit::{Admit, Answer, Gated, Gates, Proving};
use authenticate::present::{Channel, Identity, Presenter, Step};
use xcore::{Secret, SecretKind, SecretName};

use super::*;
use crate::present::{CACHING_SHA2, CachingSha2Presenter};
use crate::{scramble, seal};

const NONCE_BYTES: &[u8; 20] = b"nonce-nonce-nonce-no";

/// The gates as far as this module goes: a password claim checked against
/// the one account, `xmip` with `secret`, as the store would; a fast-path
/// claim proven by the authenticator over the inward side's cache
/// (`admit::Proving`).
struct Store(Proving);

impl Gates for Store {
    fn pass(&self, claim: &Presented) -> Result<(), String> {
        if claim.mechanism == catalog::password() {
            let right = claim.value == "xmip" && claim.proof(PASSWORD) == Some("secret");
            return right
                .then_some(())
                .ok_or_else(|| "the store refuses".to_string());
        }
        self.0.pass(claim)
    }
}

fn admitting() -> (Arc<Cache>, Gated) {
    let cache = Arc::new(Cache::default());
    let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(CachingSha2Inward::new(Arc::clone(&cache)))];
    let gates = Store(Proving(vec![Arc::new(CachingSha2Authenticator::new(
        Arc::clone(&cache),
    ))]));
    (cache, Gated::new(inward, Arc::new(gates)))
}

fn password(value: &str) -> Secret {
    let name = SecretName::new("party-x.mysql").expect("a name");
    Secret::new(name, SecretKind::Password, value.as_bytes().to_vec()).expect("a secret")
}

/// One login of `xmip` with `presented` on `channel`, this module's
/// presenter against its inward side: the far end's last answer, and every
/// challenge it sent on the way.
fn login(admit: &Gated, presented: &str, channel: Channel) -> (Answer, Vec<Vec<u8>>) {
    let held = password(presented);
    let mut client = CachingSha2Presenter
        .present(Identity::new("xmip", &held), CACHING_SHA2, &channel)
        .expect("presented");
    let opening = Opening::on(channel)
        .for_user("xmip")
        .with_nonce(NONCE_BYTES);
    let mut server = admit.exchange(PLUGIN, &opening).expect("offered");
    let mut said = NONCE_BYTES.to_vec();
    let mut challenges = Vec::new();
    loop {
        let Step::Send(answer) = client.step(&said).expect("a step") else {
            panic!("the client waits where the server asked");
        };
        match server.step(answer.bytes()) {
            Answer::Challenge(challenge) => {
                challenges.push(challenge.clone());
                said = challenge;
            }
            verdict => return (verdict, challenges),
        }
    }
}

#[test]
fn a_full_login_fills_the_cache_and_the_next_takes_the_fast_path() {
    let (cache, admit) = admitting();
    for channel in [Channel::protected(), Channel::clear()] {
        let (refused, _) = login(&admit, "wrong", channel);
        assert!(matches!(refused, Answer::Refused(_)), "{refused:?}");
        assert!(!cache.holds("xmip"), "a refused login caches nothing");
    }
    let (full, asked) = login(&admit, "secret", Channel::clear());
    let Answer::Admitted { user, last } = full else {
        panic!("admitted: {full:?}");
    };
    assert_eq!((user.as_str(), last.as_slice()), ("xmip", &[][..]));
    assert_eq!(asked[0], [PERFORM_FULL_AUTHENTICATION]);
    assert_eq!(
        asked[1],
        ServerKey::public().as_bytes(),
        "the key, asked for"
    );
    assert!(cache.holds("xmip"));
    let (fast, asked) = login(&admit, "secret", Channel::clear());
    assert!(asked.is_empty(), "nothing asked on the fast path");
    let Answer::Admitted { last, .. } = fast else {
        panic!("admitted: {fast:?}");
    };
    assert_eq!(last, [FAST_AUTH_SUCCESS]);
    let (refused, _) = login(&admit, "wrong", Channel::protected());
    assert!(matches!(refused, Answer::Refused(_)), "{refused:?}");
    assert!(!format!("{cache:?}").contains(&hex::encode(&held("secret"))));
}

#[test]
fn on_a_protected_channel_the_password_comes_as_it_is() {
    let (cache, admit) = admitting();
    let (full, asked) = login(&admit, "secret", Channel::protected());
    assert!(matches!(full, Answer::Admitted { .. }), "{full:?}");
    assert_eq!(
        asked,
        [vec![PERFORM_FULL_AUTHENTICATION]],
        "no key asked for"
    );
    assert!(cache.holds("xmip"));
}

#[test]
fn each_step_is_claimed_as_its_stage_says_and_a_stranger_refused() {
    let opening = Opening::on(Channel::clear())
        .for_user("xmip")
        .with_nonce(NONCE_BYTES);
    let inward = CachingSha2Inward::default();
    assert!(inward.open("mysql_native_password", &opening).is_none());
    let mut empty = inward.open(PLUGIN, &opening).expect("offered");
    let Claim::Presented(claim) = empty.step(&[]).expect("claimed") else {
        panic!("a claim");
    };
    assert_eq!(
        (claim.value.as_str(), claim.proof(PASSWORD)),
        ("xmip", Some(""))
    );
    assert_eq!(empty.last(), [] as [u8; 0]);
    assert!(empty.step(&[]).is_err(), "nothing after a claim");
    assert!(
        !inward.cache.holds("xmip"),
        "an empty password is not cached"
    );

    let mut unsealed = inward.open(PLUGIN, &opening).expect("offered");
    let full = unsealed
        .step(&scramble("secret", NONCE_BYTES))
        .expect("asked");
    assert_eq!(full, Claim::Challenge(vec![PERFORM_FULL_AUTHENTICATION]));
    let refused = unsealed.step(b"secret\0").expect_err("unsealed");
    assert!(refused.message.contains("not sealed"), "{refused}");
    assert!(!refused.message.contains("secret\0"));

    let mut sealed = inward.open(PLUGIN, &opening).expect("offered");
    sealed
        .step(&scramble("secret", NONCE_BYTES))
        .expect("asked");
    let pem = ServerKey::public().as_bytes();
    let envelope = seal(pem, "secret", NONCE_BYTES).expect("sealed");
    let Claim::Presented(claim) = sealed.step(&envelope).expect("claimed") else {
        panic!("a claim");
    };
    assert_eq!(claim.proof(PASSWORD), Some("secret"), "a key held already");

    let bare = Opening::on(Channel::clear());
    let refused = inward
        .open(PLUGIN, &bare)
        .expect("offered")
        .step(&[])
        .expect_err("refused");
    assert!(refused.message.contains("gave none"), "{refused}");
    let unproven = Presented::passed(mechanism(), "xmip");
    let refused = CachingSha2Authenticator::default()
        .verify(&unproven)
        .expect_err("no proof");
    assert!(refused.message.contains(NONCE), "{refused}");
}
