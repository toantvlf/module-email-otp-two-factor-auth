<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine;

use Magento\Framework\DataObject;
use Magento\TwoFactorAuth\Api\EngineInterface;
use Magento\User\Api\Data\UserInterface;
use Psr\Log\LoggerInterface;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpCodeManager;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpIssueOutcome;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpMailer;

/**
 * Email OTP 2FA engine — registered as this provider's "engine" argument in etc/di.xml's
 * virtualType of Magento\TwoFactorAuth\Model\Provider (see that core class for how
 * EngineInterface::isEnabled()/verify() get wired into the generic Provider wrapper).
 *
 * Beyond the two EngineInterface methods, this class exposes issueCodeForAuthPage()/
 * resendCode() for the Auth\Index and Auth\ResendPost controllers to call directly — mirroring
 * how core's own Google engine (Model\Provider\Engine\Google) exposes extra public methods
 * (getQrCodeAsPng(), getSecretCode()) beyond the interface for its own controllers to use.
 *
 * SECURITY: verify() is this module's actual authentication check. It delegates entirely to
 * OtpCodeManager::verifyAndConsume(), which fails closed on every non-exact-match path (no
 * code on file, expired, locked out, or a DB error) — see that class's docblock.
 */
class EmailOtp implements EngineInterface
{
    /**
     * Provider code — must match the "code" argument in etc/di.xml's virtualType and the
     * "email_otp" key merged into Magento\TwoFactorAuth\Api\ProviderPoolInterface's providers.
     */
    public const CODE = 'email_otp';

    public function __construct(
        private readonly OtpCodeManager $otpCodeManager,
        private readonly OtpMailer $otpMailer,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @inheritDoc
     *
     * Always true, exactly like core's own Google engine — whether this provider is actually
     * offered to a given admin is governed separately by Magento\TwoFactorAuth\Api\TfaInterface
     * (the "Providers to use" system config, which every registered ProviderPoolInterface entry
     * — including ours, once merged in etc/di.xml — becomes selectable in automatically).
     */
    public function isEnabled(): bool
    {
        return true;
    }

    /**
     * @inheritDoc
     */
    public function verify(UserInterface $user, DataObject $request): bool
    {
        $tfaCode = $request->getData('tfa_code');
        if (!is_string($tfaCode) || $tfaCode === '') {
            // Guards against the "Array to string conversion" PHP warning (log noise, not
            // exploitable) if a caller ever submits tfa_code as an array.
            return false;
        }

        $submittedCode = $tfaCode;

        return $this->otpCodeManager->verifyAndConsume((int) $user->getId(), $submittedCode);
    }

    /**
     * Called from Auth\Index::execute() on every GET of the code-entry page. Issues and emails
     * a brand-new code only if no still-usable one already exists — this is what stops a page
     * refresh/back-navigation from spamming a fresh email every time.
     *
     * @return string One of the OtpIssueOutcome::* constants.
     */
    public function issueCodeForAuthPage(UserInterface $user): string
    {
        $userId = (int) $user->getId();

        if ($this->otpCodeManager->hasActiveCode($userId)) {
            return OtpIssueOutcome::ALREADY_ACTIVE;
        }

        return $this->issueAndSend($user, $userId);
    }

    /**
     * Called from Auth\ResendPost::execute(). Always attempts to issue a fresh code
     * (invalidating whatever was previously on file), subject to the same 30-second throttle
     * that issueAndSend() enforces for every code-issuing path.
     *
     * @return string One of the OtpIssueOutcome::* constants.
     */
    public function resendCode(UserInterface $user): string
    {
        return $this->issueAndSend($user, (int) $user->getId());
    }

    /**
     * Single choke point for "generate a new code and email it" — both issueCodeForAuthPage()
     * and resendCode() funnel through here so the 30-second throttle (OtpCodeManager::
     * issueNewCodeIfAllowed()) and the mail-failure handling only need to exist in one place.
     */
    private function issueAndSend(UserInterface $user, int $userId): string
    {
        $code = $this->otpCodeManager->issueNewCodeIfAllowed($userId);
        if ($code === null) {
            return OtpIssueOutcome::THROTTLED;
        }

        try {
            $this->otpMailer->send($user, $code);
            return OtpIssueOutcome::SENT;
        } catch (\Throwable $e) {
            // Fail LOUD, not silent: the code was stored, but the admin has no way to receive
            // it. The caller must surface this to the admin rather than pretending it worked —
            // see Controller\Adminhtml\Auth\Index and Auth\ResendPost.
            $this->logger->error(
                'TVTCommerce_EmailOtpTwoFactorAuth: failed to send OTP email',
                ['message' => $e->getMessage(), 'userId' => $userId]
            );
            return OtpIssueOutcome::MAIL_FAILED;
        }
    }
}
