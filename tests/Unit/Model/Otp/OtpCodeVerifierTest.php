<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Tests\Unit\Model\Otp;

use PHPUnit\Framework\TestCase;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpCodeVerifier;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpVerificationOutcome;

final class OtpCodeVerifierTest extends TestCase
{
    private OtpCodeVerifier $verifier;

    protected function setUp(): void
    {
        $this->verifier = new OtpCodeVerifier();
    }

    // --- hash()/generateSalt() correctness -------------------------------------------------

    public function testHashIsDeterministicForSameCodeAndSalt(): void
    {
        self::assertSame(
            $this->verifier->hash('123456', 'fixed-salt'),
            $this->verifier->hash('123456', 'fixed-salt')
        );
    }

    public function testHashDiffersForDifferentCodesWithSameSalt(): void
    {
        self::assertNotSame(
            $this->verifier->hash('123456', 'fixed-salt'),
            $this->verifier->hash('654321', 'fixed-salt')
        );
    }

    public function testHashDiffersForSameCodeWithDifferentSalts(): void
    {
        self::assertNotSame(
            $this->verifier->hash('123456', 'salt-one'),
            $this->verifier->hash('123456', 'salt-two')
        );
    }

    public function testHashReturnsASha256HexDigest(): void
    {
        $hash = $this->verifier->hash('123456', 'fixed-salt');

        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $hash);
    }

    public function testGenerateSaltReturnsA32CharacterHexString(): void
    {
        $salt = $this->verifier->generateSalt();

        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $salt);
    }

    public function testGenerateSaltProducesDifferentValuesEachCall(): void
    {
        self::assertNotSame($this->verifier->generateSalt(), $this->verifier->generateSalt());
    }

    // --- verify(): exact-match happy path ---------------------------------------------------

    public function testVerifyReturnsValidForTheCorrectCodeBeforeExpiry(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            0,
            1000
        );

        self::assertSame(OtpVerificationOutcome::VALID, $outcome);
    }

    public function testVerifyReturnsMismatchForAnIncorrectCode(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '000000',
            $hash,
            $salt,
            2000,
            0,
            1000
        );

        self::assertSame(OtpVerificationOutcome::MISMATCH, $outcome);
    }

    // --- verify(): expiry boundary -----------------------------------------------------------

    public function testVerifyReturnsValidOneSecondBeforeExpiry(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify('123456', $hash, $salt, 2000, 0, 1999);

        self::assertSame(OtpVerificationOutcome::VALID, $outcome);
    }

    public function testVerifyReturnsExpiredWhenNowExactlyEqualsExpiry(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        // Boundary is inclusive on the expired side (>=) — see OtpCodeVerifier::verify() docblock.
        $outcome = $this->verifier->verify('123456', $hash, $salt, 2000, 0, 2000);

        self::assertSame(OtpVerificationOutcome::EXPIRED, $outcome);
    }

    public function testVerifyReturnsExpiredOneSecondAfterExpiry(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify('123456', $hash, $salt, 2000, 0, 2001);

        self::assertSame(OtpVerificationOutcome::EXPIRED, $outcome);
    }

    public function testVerifyReturnsExpiredEvenForACorrectCodeOncePastExpiry(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify('123456', $hash, $salt, 2000, 0, 5000);

        self::assertSame(OtpVerificationOutcome::EXPIRED, $outcome);
    }

    // --- verify(): attempt-limit boundary -----------------------------------------------------

    public function testVerifyReturnsValidWhenAttemptsIsOneBelowTheMax(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            OtpCodeVerifier::MAX_ATTEMPTS - 1,
            1000
        );

        self::assertSame(OtpVerificationOutcome::VALID, $outcome);
    }

    public function testVerifyReturnsLockedWhenAttemptsExactlyReachesTheMax(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            OtpCodeVerifier::MAX_ATTEMPTS,
            1000
        );

        self::assertSame(OtpVerificationOutcome::LOCKED, $outcome);
    }

    public function testVerifyReturnsLockedWhenAttemptsExceedTheMax(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            OtpCodeVerifier::MAX_ATTEMPTS + 3,
            1000
        );

        self::assertSame(OtpVerificationOutcome::LOCKED, $outcome);
    }

    public function testVerifyReturnsLockedEvenForACorrectCodeOnceAttemptsAreExhausted(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            OtpCodeVerifier::MAX_ATTEMPTS,
            1000
        );

        self::assertSame(OtpVerificationOutcome::LOCKED, $outcome);
    }

    public function testVerifyPrioritizesLockedOverExpiredWhenBothAreTrue(): void
    {
        $salt = 'fixed-salt';
        $hash = $this->verifier->hash('123456', $salt);

        // expiresAt(2000) <= now(5000) AND attempts >= MAX_ATTEMPTS: LOCKED wins, per
        // OtpCodeVerifier::verify()'s documented check ordering.
        $outcome = $this->verifier->verify(
            '123456',
            $hash,
            $salt,
            2000,
            OtpCodeVerifier::MAX_ATTEMPTS,
            5000
        );

        self::assertSame(OtpVerificationOutcome::LOCKED, $outcome);
    }
}
