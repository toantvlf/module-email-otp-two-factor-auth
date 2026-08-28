<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Controller\Adminhtml\Auth;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractAction;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Otp\OtpIssueOutcome;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine\EmailOtp;

/**
 * "Resend code" endpoint — not part of core Magento_TwoFactorAuth's own controller set, added
 * for this module's specific UX (see EmailOtp::resendCode()). Deliberately does NOT call
 * TfaSessionInterface::grantAccess() anywhere — this action only ever issues/emails a new code,
 * it never itself decides whether the admin is authenticated. Uses the exact same _isAllowed()
 * double-check as every other controller in this module, so an admin without Email OTP active
 * cannot use this endpoint to trigger emails to another account either (getUser() is always the
 * currently-logged-in admin's own session user — see Session::getUser()).
 *
 * Rate-limited via OtpCodeManager's 30-second "last_resend_at" throttle (enforced inside
 * EmailOtp::resendCode() -> issueAndSend()) so this can't be used to mail-bomb the admin's own
 * inbox or hammer the configured mail transport.
 */
class ResendPost extends AbstractAction implements HttpPostActionInterface
{
    public function __construct(
        Action\Context $context,
        private readonly Session $session,
        private readonly JsonFactory $jsonFactory,
        private readonly EmailOtp $emailOtp,
        private readonly TfaInterface $tfa
    ) {
        parent::__construct($context);
    }

    /**
     * @inheritDoc
     */
    public function execute()
    {
        $user = $this->session->getUser();
        $response = $this->jsonFactory->create();

        // _isAllowed() already guarantees $user is non-null here.
        $outcome = $this->emailOtp->resendCode($user);

        return $response->setData(match ($outcome) {
            OtpIssueOutcome::SENT => [
                'success' => true,
                'message' => (string) __('A new code has been sent to your email address.'),
            ],
            OtpIssueOutcome::THROTTLED => [
                'success' => false,
                'message' => (string) __('Please wait a moment before requesting another code.'),
            ],
            OtpIssueOutcome::MAIL_FAILED => [
                'success' => false,
                'message' => (string) __(
                    'We were unable to send the email. Please contact your site administrator.'
                ),
            ],
            default => [
                'success' => false,
                'message' => (string) __('Unable to resend code right now.'),
            ],
        });
    }

    /**
     * @inheritDoc
     */
    protected function _isAllowed()
    {
        $user = $this->session->getUser();

        return $user
            && $this->tfa->getProviderIsAllowed((int) $user->getId(), EmailOtp::CODE)
            && $this->tfa->getProvider(EmailOtp::CODE)->isActive((int) $user->getId());
    }
}
