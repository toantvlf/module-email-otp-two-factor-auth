<?php
declare(strict_types=1);

namespace TVTCommerce\EmailOtpTwoFactorAuth\Block;

use Magento\Backend\Block\Template;

/**
 * Content block for the "Enable Email OTP?" confirmation page (see
 * view/adminhtml/layout/tvtemailotp_configure_index.xml and
 * view/adminhtml/templates/configure.phtml).
 */
class Configure extends Template
{
    public function getConfirmUrl(): string
    {
        return $this->getUrl('tvtemailotp/configure/post');
    }
}
