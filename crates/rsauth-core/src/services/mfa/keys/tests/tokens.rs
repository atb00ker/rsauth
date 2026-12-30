//! What an added or removed second factor does with the account's personal access tokens
//! (ADR-022): they end by default, and with `AUTH_ACCESS_TOKENS_END_ON_FACTOR_CHANGE` off the
//! request has to say whether they do.

use super::*;
use crate::services::{AccessTokenService, NewAccessToken};
use crate::values::Scope;

/// An account whose second factors change while it holds an access token.
struct Holder {
    harness: Harness,
    mfa: Arc<MfaService>,
    tokens: Arc<AccessTokenService>,
    signed: SignedIn,
    secret: Vec<u8>,
    blue: SoftKey,
}

/// The four changes of a second factor by a signed-in person, in an order that works.
#[derive(Clone, Copy, Debug)]
enum Change {
    AddAuthenticator,
    AddKey,
    RemoveKey,
    RemoveAuthenticator,
}

const CHANGES: [Change; 4] = [
    Change::AddAuthenticator,
    Change::AddKey,
    Change::RemoveKey,
    Change::RemoveAuthenticator,
];

fn settings(builder: AuthConfigBuilder, role: Option<Role>) -> AuthConfigBuilder {
    let mfa = MfaConfig::builder(KEY)
        .required_roles(role.into_iter().collect())
        .webauthn(relying_party());
    builder
        .public_url(SERVER)
        .mfa(mfa.build().expect("valid settings"))
}

/// Access tokens are on; `builder` holds the settings about them.
async fn holder(builder: AuthConfigBuilder) -> Holder {
    let harness = Harness::with(settings(builder, None)).await;
    let signed = harness.register("root").await.expect("registers");
    let holder = Holder {
        mfa: harness.auth.mfa().expect("two-factor on").clone(),
        tokens: harness.auth.access_tokens().expect("tokens on").clone(),
        signed,
        secret: Vec::new(),
        blue: SoftKey::new("blue"),
        harness,
    };
    holder.create().await;
    holder
}

impl Holder {
    async fn person(&self) -> Principal {
        self.harness.principal(&self.signed).await
    }

    async fn create(&self) {
        let input = NewAccessToken::new("Script", vec![Scope::Read], 30);
        let person = self.person().await;
        let created = self.tokens.create(&person, input).await;
        created.expect("created");
    }

    async fn held(&self) -> usize {
        let held = self.tokens.list(&self.person().await).await;
        held.expect("listed").len()
    }

    /// The code of the next time step.
    fn code(&self) -> String {
        let clock = &self.harness.fakes.clock;
        clock.advance(SignedDuration::from_secs(30));
        let step = totp::step(clock.now());
        totp::format(totp::code(
            self.harness.fakes.tokens.as_ref(),
            &self.secret,
            step,
        ))
    }

    /// Makes `change` with each of `choices` in turn; every request sends the same proof, and
    /// the answers come back in that order.
    async fn change(
        &mut self,
        change: Change,
        choices: &[Option<AccessTokenChoice>],
    ) -> Vec<AuthResult<()>> {
        let mfa = self.mfa.clone();
        let person = self.person().await;
        let mut answers = Vec::new();
        match change {
            Change::AddAuthenticator => {
                let setup = mfa.begin(&person).await.expect("begins");
                self.secret = decode(&setup.secret);
                let code = self.code();
                for choice in choices {
                    answers.push(mfa.confirm(&person, &code, &client(), *choice).await);
                }
            }
            Change::AddKey => {
                let options = mfa.register_options(&person, false).await.expect("begins");
                let blue = self.blue.attest(&options.challenge);
                for choice in choices {
                    let added = mfa.register(&person, &blue, None, false, *choice).await;
                    answers.push(added.map(|_| ()));
                }
            }
            Change::RemoveKey => {
                let key = self.harness.fakes.store.all_passkeys()[0].id;
                let code = self.code();
                for choice in choices {
                    let code = code.as_str();
                    let removed = mfa.remove_key(&person, key, code, &client(), *choice).await;
                    answers.push(removed);
                }
            }
            Change::RemoveAuthenticator => {
                let code = self.code();
                for choice in choices {
                    let code = code.as_str();
                    answers.push(mfa.remove(&person, code, &client(), *choice).await);
                }
            }
        }
        answers
    }
}

#[tokio::test]
async fn a_changed_factor_ends_the_tokens_by_default() {
    let mut holder = holder(AuthConfig::builder().access_tokens(true)).await;
    for change in CHANGES {
        assert_eq!(holder.held().await, 1);
        let answers = holder.change(change, &[None]).await;
        assert!(answers[0].is_ok(), "{change:?}: {answers:?}");
        assert_eq!(holder.held().await, 0, "{change:?}");
        holder.create().await;
    }
}

#[tokio::test]
async fn a_choice_the_server_makes_is_refused() {
    let mut holder = holder(AuthConfig::builder().access_tokens(true)).await;
    for change in CHANGES {
        for choice in [AccessTokenChoice::Keep, AccessTokenChoice::End] {
            // The refused request spends nothing: the same proof works without the choice.
            let sent = [Some(choice)];
            let answers = holder.change(change, &sent).await;
            assert!(
                matches!(&answers[0], Err(AuthError::Validation { field, .. }) if *field == "accessTokens"),
                "{change:?}: {answers:?}"
            );
            assert_eq!(holder.held().await, 1, "{change:?}");
        }
        let answers = holder.change(change, &[None]).await;
        assert!(answers[0].is_ok(), "{change:?}: {answers:?}");
        holder.create().await;
    }
}

#[tokio::test]
async fn the_person_chooses_while_the_setting_is_off() {
    for (choice, left) in [(AccessTokenChoice::End, 0), (AccessTokenChoice::Keep, 1)] {
        let builder = AuthConfig::builder()
            .access_tokens(true)
            .factors_end_tokens(false);
        let mut holder = holder(builder).await;
        for change in CHANGES {
            let before = holder.held().await;
            // The same proof works after the refusal, so nothing was spent.
            let answers = holder.change(change, &[None, Some(choice)]).await;
            assert!(
                matches!(answers[0], Err(AuthError::AccessTokenChoiceRequired)),
                "{change:?}: {answers:?}"
            );
            assert!(answers[1].is_ok(), "{change:?}: {answers:?}");
            assert_eq!(before, 1);
            assert_eq!(holder.held().await, left, "{change:?} {choice:?}");
            if left == 0 {
                holder.create().await;
            }
        }
    }
}

#[tokio::test]
async fn recovery_codes_leave_the_tokens_alone() {
    let mut holder = holder(AuthConfig::builder().access_tokens(true)).await;
    let added = holder.change(Change::AddAuthenticator, &[None]).await;
    assert!(added[0].is_ok(), "{added:?}");
    holder.create().await;
    let code = holder.code();
    let codes = holder
        .mfa
        .generate(&holder.person().await, code.as_str(), &client())
        .await;
    codes.expect("generated");
    let code = holder.code();
    let cleared = holder
        .mfa
        .clear(&holder.person().await, code.as_str(), &client())
        .await;
    cleared.expect("cleared");
    assert_eq!(holder.held().await, 1);
}

/// A factor enrolled during a sign-in is a change as well: the challenge does not say whether
/// the tokens end, so the request does.
#[tokio::test]
async fn an_enrollment_at_sign_in_follows_the_setting() {
    for (choice, left) in [
        (None, 0),
        (Some(AccessTokenChoice::End), 0),
        (Some(AccessTokenChoice::Keep), 1),
    ] {
        for keyed in [false, true] {
            let builder = AuthConfig::builder()
                .access_tokens(true)
                .factors_end_tokens(choice.is_none());
            let harness = Harness::with(settings(builder, Some(Role::Manager))).await;
            let root = harness.root().await;
            harness.create(&root, "alice", Role::User).await;
            harness.fakes.clock.advance(SignedDuration::from_secs(1));
            let first = harness.login("alice", PASSWORD).await.expect("signs in");
            let alice = harness.principal(&first).await;
            let tokens = harness.auth.access_tokens().expect("tokens on").clone();
            let input = NewAccessToken::new("Script", vec![Scope::Read], 30);
            let created = tokens.create(&alice, input).await.expect("created");
            // The role now requires a second factor.
            let patch = UserPatch {
                role: Some(Role::Manager),
                ..UserPatch::default()
            };
            let accepted = AcceptedWays::default();
            let changed = UserRepository::update(
                harness.fakes.store.as_ref(),
                None,
                alice.user_id,
                &patch,
                harness.fakes.clock.now(),
                &accepted,
            );
            changed.await.expect("promoted");
            let mfa = harness.auth.mfa().expect("two-factor on").clone();
            let SignIn::EnrollmentRequired(step) = sign_in(&harness, "alice").await else {
                panic!("enrollment first");
            };
            let challenge = step.challenge.expose();
            let blue = SoftKey::new("blue");
            let finish = async |sent: Option<AccessTokenChoice>| {
                if keyed {
                    let options = mfa.enroll_options(challenge, &client()).await?;
                    let blue = blue.attest(&options.challenge);
                    return mfa
                        .enroll_key(challenge, &blue, None, &client(), sent)
                        .await;
                }
                let secret = decode(&mfa.enroll(challenge, &client()).await?.secret);
                let step = totp::step(harness.fakes.clock.now());
                let code = totp::code(harness.fakes.tokens.as_ref(), &secret, step);
                mfa.finish(challenge, &totp::format(code), &client(), sent)
                    .await
            };
            if choice.is_some() {
                let refused = finish(None).await;
                assert!(
                    matches!(refused, Err(AuthError::AccessTokenChoiceRequired)),
                    "{refused:?}"
                );
            }
            finish(choice).await.expect("signed in");
            let verified = tokens.verify(created.token.expose(), Scope::Read).await;
            assert_eq!(
                usize::from(verified.is_ok()),
                left,
                "{choice:?} {keyed} {verified:?}"
            );
        }
    }
}
