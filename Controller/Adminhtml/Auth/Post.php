<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Controller\Adminhtml\Auth;

use Magento\Backend\App\Action;
use Magento\Backend\Model\Auth\Session;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\DataObjectFactory;
use Magento\Framework\Exception\NoSuchEntityException;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Magento\TwoFactorAuth\Api\TfaSessionInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\AbstractAction;
use Magento\TwoFactorAuth\Model\AlertInterface;
use TVTCommerce\EmailOtpTwoFactorAuth\Model\Provider\Engine\EmailOtp;

/**
 * THE authentication boundary for this module. Mirrors
 * vendor/magento/module-two-factor-auth/Controller/Adminhtml/Google/Authpost.php line for line:
 * same $user/$response/$request construction, same verify()-then-grantAccess() shape, same
 * _isAllowed() double-check. Re-read side by side against that file after writing this one —
 * see the module's final verification step.
 *
 * grantAccess() (Magento\TwoFactorAuth\Api\TfaSessionInterface) is the single call in this
 * entire module that actually lets an admin into the backend. It is only ever reached inside
 * the `if ($this->emailOtp->verify(...))` branch below, which itself only ever returns true via
 * OtpCodeManager::verifyAndConsume()'s single VALID branch (see that class + OtpCodeVerifier).
 */
class Post extends AbstractAction implements HttpPostActionInterface
{
    public function __construct(
        Action\Context $context,
        private readonly Session $session,
        private readonly JsonFactory $jsonFactory,
        private readonly EmailOtp $emailOtp,
        private readonly TfaSessionInterface $tfaSession,
        private readonly TfaInterface $tfa,
        private readonly AlertInterface $alert,
        private readonly DataObjectFactory $dataObjectFactory
    ) {
        parent::__construct($context);
    }

    /**
     * @inheritdoc
     *
     * @throws NoSuchEntityException
     */
    public function execute()
    {
        $user = $this->session->getUser();
        $response = $this->jsonFactory->create();
        /** @var \Magento\Framework\DataObject $request */
        $request = $this->dataObjectFactory->create(['data' => $this->getRequest()->getParams()]);

        if ($this->emailOtp->verify($user, $request)) {
            $this->tfaSession->grantAccess();
            $response->setData(['success' => true]);
        } else {
            $this->alert->event(
                'TVTCommerce_EmailOtpTwoFactorAuth',
                'Email OTP invalid code',
                AlertInterface::LEVEL_WARNING,
                $user->getUserName()
            );

            $response->setData(['success' => false, 'message' => 'Invalid code']);
        }

        return $response;
    }

    /**
     * Check if admin has permissions to visit related pages
     *
     * @return bool
     */
    protected function _isAllowed()
    {
        $user = $this->session->getUser();

        return $user
            && $this->tfa->getProviderIsAllowed((int) $user->getId(), EmailOtp::CODE)
            && $this->tfa->getProvider(EmailOtp::CODE)->isActive((int) $user->getId());
    }
}
