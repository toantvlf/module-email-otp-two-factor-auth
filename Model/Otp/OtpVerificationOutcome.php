<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp;

/**
 * The four possible verdicts OtpCodeVerifier::verify() can return. Kept as string constants
 * (rather than a native PHP enum) so this stays trivially usable from both the pure unit tests
 * and the Magento-aware OtpCodeManager without any framework dependency either way.
 *
 * Every non-VALID outcome means "deny access" — see OtpCodeManager::verifyAndConsume(), which is
 * the only caller and always fails closed on LOCKED/EXPIRED/MISMATCH.
 */
final class OtpVerificationOutcome
{
    public const VALID = 'valid';
    public const EXPIRED = 'expired';
    public const LOCKED = 'locked';
    public const MISMATCH = 'mismatch';

    private function __construct()
    {
        // Static constants holder only.
    }
}
