<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp;

/**
 * The four possible results of attempting to issue and email a new OTP — returned by
 * Model\Provider\Engine\EmailOtp::issueCodeForAuthPage() / resendCode() and consumed by the
 * Auth\Index / Auth\ResendPost controllers to decide what to show the admin.
 */
final class OtpIssueOutcome
{
    /** A new code was generated and the email was sent successfully. */
    public const SENT = 'sent';

    /** A still-valid, non-expired, non-locked code already exists — nothing new was sent. */
    public const ALREADY_ACTIVE = 'already_active';

    /** The 30-second resend cooldown has not elapsed yet — nothing new was sent. */
    public const THROTTLED = 'throttled';

    /** A new code was generated and stored, but the email itself failed to send. */
    public const MAIL_FAILED = 'mail_failed';

    private function __construct()
    {
        // Static constants holder only.
    }
}
