# If You Lose a Password, Passkey, or Recovery Key

A guide for people who use an app built on RSAuth. Apps can link to this page or copy it into their own help pages. Each app chooses which features it turns on and may name them a little differently, so a step below may not apply to every app.

## Two Things to Keep Apart

- **Signing in** proves to the app that you are you. You sign in with a password, a passkey, an email link, or an account at another service (such as Microsoft or Google). Many apps also ask for a second step: a code from an authenticator app, a security key, or a one-time recovery code.
- **Unlocking your private data** is a second lock that some apps offer. When it is on, your data is scrambled on your own device before it is saved, and only your devices can read it. Not even the people who run the app can read it, and that is the point: they also cannot open it for you.

The app can always help you get back in. Only you can unlock your private data.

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
| Your sign-in password | Yes, after a reset by email or by an administrator, if the app offers it | Yes, with any other way to unlock. Your old password no longer unlocks it, even after the reset |
| A passkey or security key | Yes, with another sign-in method or recovery code, or after an administrator clears your second steps, if the app offers it | Yes, with any other way to unlock |
| Your recovery key | Yes, it is not used for signing in | Yes, with any other way to unlock |
| Your encryption passphrase | Yes, it is not used for signing in | Yes, with any other way to unlock |
| Every way to unlock | Yes, as above | **No.** Nobody can recover the data, including the people who run the app |

### You Forgot Your Sign-In Password

- If the app offers "forgot password", it emails you a link or a code, and you choose a new password. Until you finish, your old password keeps working.
- If not, an administrator of the app can set you up to choose a new password.
- Either way you sign in again on every device afterwards.
- If your sign-in password also unlocked your private data, it does not anymore. The reset gives you back your account, not your data. Unlock once with another way (your recovery key, passphrase, or security key), and the app can then link your new password to your data again.

Changing your password while you still know it is different: the app updates the link to your data at the same time, and nothing else changes. If that step is interrupted (for example, you close the window too early), unlock once with another way and the app fixes it.

### You Lost a Passkey or Security Key

- **For signing in:** use another sign-in method, or one of your recovery codes for the second step. If you have none left, an administrator may be able to clear your second steps so you can set them up again (only in apps that turn this on). Clearing them does not touch your private data or its ways to unlock.
- **For your private data:** use any other way to unlock.
- A lost security key alone does not open your private data: it still needs its PIN or your fingerprint or face.
- A passkey saved in a password manager that syncs (such as on your phone's account) may still be on your other devices. Check there first.
- Once you are back in, remove the lost key from your settings and add a replacement.

### You Lost Your Recovery Key or Passphrase

Neither is used for signing in, so your account is fine. Unlock with any other way you set up, then make a new recovery key or passphrase in your settings and remove the old one.

### You Lost Every Way to Unlock

Your private data cannot be recovered by anyone: not by you, not by the app's administrators, not by its developers. You can still sign in and use the app, and you can start over with a new lock, but the old private data stays unreadable.

This is the price of data that only you can read, and it is why the steps below matter.

## Stay Safe Before Anything Is Lost

- **Keep at least two ways to unlock, of different kinds.** For example, a security key and a recovery key. Apps remind you while you have only one.
- **Save your recovery key** somewhere apart from your devices: printed in a drawer, or in a password manager you can reach from another device.
- **Save your recovery codes** for the second sign-in step when the app shows them.
- **After a loss, add a replacement right away,** so you are back to two ways before anything else goes missing.
- **If a key or code may be in someone else's hands,** removing it from your settings stops it from opening anything new. To make sure it cannot open the data it could already reach, change your data's lock completely (some apps call this "rotating" the key); the app then scrambles your data again under a new lock.
