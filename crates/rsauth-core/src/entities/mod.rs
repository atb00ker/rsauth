//! Entities: `User` (with its `Lockout` state), `Session`, `AccessToken`, the OPAQUE records, the external
//! `Identity` linked to an account, the `Challenge` of email sign-in, and the `Principal` a verified request carries, plus the
//! repository inputs that create or change them.
//!
//! Entity fields are public so adapters can build them from storage. Applications read them but
//! should not construct them; new fields may appear in any release.

mod access_token;
mod challenge;
mod group_changes;
mod identity;
mod lockout;
mod mfa;
mod opaque;
mod passkey;
mod principal;
mod session;
mod sharing;
mod sharing_input;
mod signup;
mod user;
mod vault;

pub use crate::entities::access_token::{
    ACCESS_TOKEN_PREFIX, AccessToken, AccessTokenChoice, MAX_ACCESS_TOKENS, MAX_TOKEN_NAME_CHARS,
};
pub use crate::entities::challenge::{
    Attempt, CODE_ALPHABET, CODE_CHARS, Challenge, ChallengeKey, Guess, Purpose, TAG_CHARS, code,
    code_tag, display_code, read_code, read_tagged_code,
};
pub use crate::entities::group_changes::GroupChanges;
pub(crate) use crate::entities::group_changes::{
    GroupChange, Head, Listed, Next, ParsedHeader, SharedChange,
};
#[cfg(feature = "email")]
pub(crate) use crate::entities::identity::derive_username;
pub use crate::entities::identity::{AcceptedWays, Identity, IdentityKey, Provider, SignInWays};
pub use crate::entities::lockout::{Lockout, Reservation, Subject};
pub use crate::entities::mfa::{
    Factors, MfaChallenge, MfaPurpose, RECOVERY_CHARS, RECOVERY_CODES, TotpFactor,
    display_recovery, read_recovery, recovery_code,
};
pub use crate::entities::opaque::{
    Ended, MAX_DEVICES, NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState,
};
pub use crate::entities::passkey::{
    ALGORITHMS, Added, Assertion, Attestation, Ceremony, CeremonyPurpose, CreationOptions, EDDSA,
    ES256, Enrolling, Expectation, KeyDescriptor, MAX_PASSKEYS, ML_DSA_44, ML_DSA_65, ML_DSA_87,
    MustRemain, NewCredential, PUBLIC_KEY, Passkey, PasskeyChallenge, RS256, Rejection, Removal,
    RequestOptions, Verified, check_credential, check_prf,
};
pub use crate::entities::principal::{Access, Caller, Principal};
pub use crate::entities::session::{MAX_SESSIONS, Session};
pub use crate::entities::sharing::{
    Changed, GROUPS_PAGE, GroupAccess, GroupItem, GroupPage, GroupPerson, GroupRest, Leaving,
    MANAGERS_PAGE, MAX_CHANGES, MAX_GROUPS_INSIDE, MAX_INVITATIONS, MAX_INVITATIONS_FROM_ONE,
    MAX_LISTED, MAX_MANAGED_GROUPS, MAX_MEMBERS, MAX_PRIVATE_GROUPS, Membership, OwnSlot,
    PageEntry, PastKey, PersonKey, PublicKey, SHARING_ANSWER_BYTES, SHARING_GROUPS_BYTES,
    SHARING_SCHEME, SharingKey, SignedHeader, Since,
};
pub(crate) use crate::entities::sharing_input::Vouching;
pub use crate::entities::sharing_input::{OwnSlotInput, PublicKeyInput, SharingInput};
pub use crate::entities::signup::{MAX_NOTE_CHARS, SignupRequest, Verdict};
pub use crate::entities::user::{
    Admission, NewUser, RegisterPolicy, User, UserPatch, check_setup_open,
};
pub use crate::entities::vault::{
    KeySlot, MAX_SLOTS, RETIRED_KEYS_PAGE, Refusal, RetiredKey, STARTED_OVER_PAGE, ServerCopy,
    StartedOver, Successor, Vault, VaultStatus, admit,
};
