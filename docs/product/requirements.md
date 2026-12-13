# Requirements

## The Product

RSAuth gives host39 apps a shared foundation for sign-in, access decisions and, where appropriate, end-to-end encryption. The audience is both the person using the apps and the maintainer integrating them. An owner using Authelia in a home lab should not have to replace it to adopt another host39 product; preserve the existing integration.

## What Signing in Should Feel Like

- Give users a recognizable sign-in and access experience across apps while leaving each app responsible for what its own features mean. Sharing an authentication foundation does not mean every app can see every other app's data.
- Protect sensitive data without handing users a separate collection of passwords or making routine actions noticeably harder. In an app with an encrypted vault, test whether a person can sign in and reach their data without having to understand the vault machinery.
- Make clear which information is protected end to end and what needs to remain available to operate the service. Taskies and Rolodex have clear use cases. Copilot and Fairshare were discussed but shouldn't get a blanket commitment that ignores their different workflows.

### Additional Project Details

- A substantial implementation and issue backlog already exist. Preserve existing Authelia support, the chosen home-lab identity provider, and use the repository as the shared auth dependency.
- Make E2EE available where useful: explicitly Taskies and Rolodex; Copilot was raised as a possibility and Fairshare was uncertain. Decide application by application. Investigate end-to-end encryption of names in auth tables and whether email addresses can be encrypted without breaking outbound email.

## Decisions to Make Before Promising Behavior

- Compare passkey-based access with a password/passphrase-based path. Decide how unlock, sign-in on a second device and loss of a credential should work together. A shared credential for sign-in and vault unlock was an idea, not a settled design.
- Work through profile data separately: a name may be treated differently from an email address needed for sending mail. Do not promise address confidentiality without establishing how mail delivery still works.
- Integrating the Rust port of NetworthDB is in scope; an interim Node bridge is not part of that migration unless its value is demonstrated. Keep compatibility and maintenance costs visible when evaluating additional integration paths.

### Additional Project Details

- Research a passkey-only unlock versus allowing passphrases/passwords as well. Evaluate using the same credential for sign-in and vault unlock with OPAQUE where applicable; verify current OPAQUE implementation rather than assuming it. The recording did not choose a cryptographic design.
- Port NetworthDB directly to Rust; do not introduce a Node bridge for the migration.

## What to Validate

An existing Authelia user can adopt a second app without duplicating the identity setup. A nontechnical user can unlock protected data on a normal day, and the product explains what happens when a credential is lost. A maintainer can tell which data and permissions a new app is actually getting.
