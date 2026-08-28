# TVTCommerce_EmailOtpTwoFactorAuth

Free, MIT-licensed Magento 2 admin extension from [TVT Commerce](https://tvtcommerce.com). Adds
**Email OTP** as a new, selectable Two-Factor Authentication provider inside Magento core's own
`Magento_TwoFactorAuth` module — the same framework behind Google Authenticator, Duo, Authy, and
U2F, all of which already ship in core. Admins who find TOTP apps too much friction can instead
get a 6-digit code emailed to their own registered admin email address at every login.

## ⚠ Security trade-off — read this before enabling

**Email OTP is only as strong as the admin's own email account.** If an admin's registered email
inbox is compromised (weak/reused email password, no 2FA on the mailbox itself, a malicious mail
forwarding rule, etc.), an attacker who already has that admin's Magento password can also
retrieve the OTP code and log in — Email OTP provides **no protection** in that specific
scenario. This is an inherent, known trade-off of email-based 2FA in general, not a bug in this
module. TOTP apps (Google Authenticator) and hardware keys (U2F) do not share this weakness,
because they don't depend on a second online account.

**Before rolling this out as the only 2FA method on a live store:**

1. Test it on a staging copy first.
2. Keep **at least one other admin account** configured with a *different* 2FA provider (Google
   Authenticator, etc.) as a safety net, in case of any email-deliverability issue (SMTP
   misconfiguration, spam filtering, an admin's mailbox being temporarily unreachable) that would
   otherwise leave every admin locked out of the backend with no way to receive a code.
3. Send yourself a real test login before depending on this for your only admin account.

## What it does

- Adds an **Email OTP** entry to **Stores > Configuration > Security > 2FA > General >
  Providers to use** — Magento core's own existing multiselect, unchanged. No new system config
  section of this module's own is needed; this module only registers the new provider into
  core's provider pool (see `etc/di.xml`).
- Once an admin enables it (**System > My Account** 2FA enrollment prompt, or the reset flow
  under **System > All Users**), every subsequent login prompts for a 6-digit code that is:
  - Emailed to that admin's own registered admin email address (`user->getEmail()`) — nowhere
    else.
  - Valid for **10 minutes**, and **single-use** — it is invalidated the moment it's verified
    successfully, even if resubmitted.
  - Locked out after **5 wrong attempts** — the admin must request a new code (via "Resend
    code") rather than being allowed to keep guessing against the same one.
- A **"Resend code"** link on the code-entry page issues a brand-new code, but is throttled to
  once every **30 seconds** per admin, so mashing it can't mail-bomb the admin's own inbox or
  hammer the store's configured mail transport.
- Reloading/going back to the code-entry page does **not** send a new email every time — a new
  code is only generated when no still-usable one already exists.
- Supports Magento's built-in **"Reset"** action under **System > All Users** (the same
  `canReset` mechanism Google/Authy/U2F already use), letting another sufficiently-privileged
  admin clear a locked-out admin's Email OTP configuration.

## How it works (implementation notes, for reviewers)

This module intentionally does **not** write a new 2FA framework — it plugs into
`Magento_TwoFactorAuth`'s existing, generic extension points:

- `Model\Provider\Engine\EmailOtp` implements core's `Api\EngineInterface` (`isEnabled()`,
  `verify()`). `verify()` is the actual authentication check for this provider — see its
  docblock and `Model\Otp\OtpCodeManager::verifyAndConsume()`.
- `etc/di.xml` merges a new item into core's own
  `Magento\TwoFactorAuth\Api\ProviderPoolInterface` array argument, and declares a `virtualType`
  of core's generic `Magento\TwoFactorAuth\Model\Provider` class (the exact same pattern core
  uses for its own Google/Duo/Authy/U2F providers) — this module supplies only the engine class
  and labels/routes, never its own `Provider` implementation.
- `Controller\Adminhtml\Auth\Post` (the code-verification POST) and every other controller in
  this module extend core's `Controller\Adminhtml\AbstractAction`, whose `dispatch()` override is
  what actually enforces `_isAllowed()` before any `execute()` runs — the same gate every other
  2FA provider's controllers rely on.
- The OTP code itself is never stored in plaintext. `Model\Otp\OtpCodeVerifier` (framework-free,
  unit-tested — see `tests/Unit/Model/Otp/OtpCodeVerifierTest.php`) hashes each code with a
  per-code random salt (`hash('sha256', $code . $salt)`) and compares submissions with
  `hash_equals()` (timing-safe). `Model\Otp\OtpCodeManager` is the thin Magento-aware wrapper
  that persists/loads that hash against the `tvt_email_otp_code` table (`etc/db_schema.xml`) and
  drives the fail-closed decisions (see that class's docblock for exactly which checks fail
  closed vs. fail open, and why).
- Email is sent via `Magento\Framework\Mail\Template\TransportBuilder` +
  `etc/email_templates.xml` (`Model\Otp\OtpMailer`) — the same pattern
  `module-smtp-config`'s test-email button and `module-ai-copilot`'s daily digest cron use, so it
  rides whatever SMTP transport is already configured for the store.

## Requirements

- Magento 2.4.x, PHP 8.1+
- `magento/module-two-factor-auth` (ships with Magento core)

## Installation

Copy (or symlink) this directory to `app/code/TVTCommerce/EmailOtpTwoFactorAuth`, then:

```
bin/magento module:enable TVTCommerce_EmailOtpTwoFactorAuth
bin/magento setup:upgrade
bin/magento cache:flush
```

Then add **Email OTP** to **Stores > Configuration > Security > 2FA > General > Providers to
use**, and have each admin enroll from their own "Set up 2FA" prompt.

## License

MIT — see `composer.json`.
