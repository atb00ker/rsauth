# If You Lose a Password, Passkey, or Recovery Key

A guide for people who use an app built on RSAuth. Apps can link to this page or copy it into their own help pages. Each app chooses which features it turns on and may name them a little differently, so a step below may not apply to every app.

## Two Things to Keep Apart

- **Signing in** proves to the app that you are you. You sign in with a password, a passkey, an email link, or an account at another service (such as Microsoft or Google). Many apps also ask for a second step: a code from an authenticator app, a security key, or a one-time recovery code.
- **Unlocking your private data** is a second lock that some apps offer. When it is on, your data is scrambled on your own device before it is saved, and only your devices can read it. Not even the people who run the app can read it, and that is the point: they also cannot open it for you.

You can get back in if you still have a supported way to prove who you are, or if your administrator or sign-in provider can verify you. Once you sign in again, data your app server can open is still available. If you chose to let only your devices open your data, you'll need an existing way to unlock it.

## Your Ways to Unlock

If you turned on the second lock, you set up one or more ways to unlock it:

- an **encryption passphrase** (a long password used only for this),
- a **recovery key** (a long code the app showed you once, to print or save),
- a **security key or passkey** (a small hardware key, or a passkey on your phone or computer),
- your **sign-in password** (some apps let it unlock your data too, but never as your only way to unlock).

**Any one of them is enough.** You do not need all of them, only one that still works. Your data is lost only when every one of your ways to unlock is gone.

## What Happens in Each Case

| You Lost | Can You Sign In? | Can You Unlock Your Private Data? |
| --- | --- | --- |
| Your sign-in password | If you can reset it by verified email or with an administrator, and complete any required second step | With another way to unlock. After the reset, the new password does not unlock the old password slot |
| A passkey or security key | If you have another way to sign in and can complete any required second step | With any other way to unlock |
| Your authenticator | If you complete the first sign-in step and have a remaining second factor or unused recovery code, or your app's administrator can reset your second steps | Your vault still uses the unlock methods you set up |
| More than one sign-in credential | If your remaining credentials, verified email, or an approved administrator or provider can satisfy each required sign-in step | With any usable way to unlock |
| Every way to prove your identity | Only if an administrator or sign-in provider can independently verify you and offers recovery | Your data and its unlock methods stay in place |
| Your recovery key | Yes, it is not used for signing in | Yes, with any other way to unlock |
| Your encryption passphrase | Yes, it is not used for signing in | Yes, with any other way to unlock |
| Every way to unlock | If you still meet the sign-in requirements above | **No.** Nobody can recover the device-only data, including the people who run the app |

### You Forgot Your Sign-In Password

- If you have a verified email address on the account and the app offers “Forgot password”, ask for a link or code. Using it signs out your devices. Your old password keeps working until you finish choosing a new one.
- If your app offers administrator-assisted recovery, an administrator can help you choose a new local password after verifying you. If you sign in through an external service, use that service's recovery process.
- Sign in again with your new password and complete any required second step. If the app says sign-in passkeys were removed, set up replacements in your account settings.
- If a password reset would remove all your current second factors, the app cannot complete the reset. Try a passkey you can still access or another sign-in method already available for your account. If the app offers administrator help with lost second factors, follow its instructions for verifying your identity.
- If your sign-in password also unlocked your device-only data, unlock once with another way (your recovery key, passphrase, or security key). Then you can link your new password to your data again.

Changing your password while you still know it is different: the app updates the link to your data at the same time, and nothing else changes. If that step is interrupted (for example, you close the window too early), unlock once with another way and the app fixes it.

### You Lost a Passkey or Security Key

- **For signing in:** use another passkey or another sign-in method already available to your account. If you are asked for a second step, use another enrolled factor or one of your saved MFA recovery codes. If you have none left, an administrator may be able to clear your second steps so you can set them up again (only in apps that turn this on). Clearing them leaves your private data and its ways to unlock in place.
- **For your private data:** use any other way to unlock.
- A lost security key alone does not open your private data: it still needs its PIN or your fingerprint or face.
- A passkey saved in a password manager that syncs (such as on your phone's account) may still be on your other devices. Check there first.
- Once you are back in, remove the lost key from your settings and add a replacement.

### You Lost Your Recovery Key or Passphrase

Neither is used for signing in, so your account is fine. Unlock with any other way you set up, then make a new recovery key or passphrase in your settings and remove the old one.

### You Lost Every Way to Unlock

Without a working unlock method, no one can recover your device-only data. You can still sign in if you meet the account's sign-in requirements. The old data stays in place and unreadable. Starting over is a separate choice that can delete the old data.

This is the price of data that only you can read, and it is why the steps below matter.

## Stay Safe Before Anything Is Lost

- **Keep at least two ways to unlock, of different kinds.** For example, a security key and a recovery key. Apps remind you while you have only one.
- **Save your recovery key** somewhere apart from your devices: printed in a drawer, or in a password manager you can reach from another device.
- **Save your recovery codes** for the second sign-in step when the app shows them.
- **After a loss, add a replacement right away,** so you are back to two ways before anything else goes missing.
- **If a key or code may be in someone else's hands,** removing it from your settings stops it from opening anything new. To make sure it cannot open the data it could already reach, change your data's lock completely (some apps call this "rotating" the key); the app then scrambles your data again under a new lock.
