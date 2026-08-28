<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Block;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;

/**
 * Content block for the code-entry page (see view/adminhtml/layout/tvtemailotp_auth_index.xml
 * and view/adminhtml/templates/auth.phtml). Deliberately plain — no jsLayout/knockout wiring
 * like core's Block\Provider\Google\Auth; this module's own JS
 * (view/adminhtml/web/js/auth.js) posts directly to the URLs below via jQuery.
 */
class Auth extends Template
{
    public function __construct(Context $context, array $data = [])
    {
        parent::__construct($context, $data);
    }

    public function getVerifyUrl(): string
    {
        return $this->getUrl('tvtemailotp/auth/post');
    }

    public function getResendUrl(): string
    {
        return $this->getUrl('tvtemailotp/auth/resendPost');
    }

    /**
     * Where to send the admin after a successful code verification — the normal post-login
     * startup page, exactly like core's Block\Provider\Google\Auth::getJsLayout() does via
     * $this->_urlBuilder->getStartupPageUrl().
     */
    public function getSuccessUrl(): string
    {
        return $this->getUrl($this->_urlBuilder->getStartupPageUrl());
    }
}
