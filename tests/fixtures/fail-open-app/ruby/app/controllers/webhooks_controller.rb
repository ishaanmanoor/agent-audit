class WebhooksController < ApplicationController
  def valid_signature?(body, signature)
    secret = ENV["SHIPPING_WEBHOOK_SECRET"]
    return true if secret.blank?

    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, body)
    ActiveSupport::SecurityUtils.secure_compare(expected, signature.to_s)
  end

  def valid_mail_signature?(body, signature)
    secret = ENV["MAIL_WEBHOOK_SECRET"]
    return false if secret.blank?

    expected = OpenSSL::HMAC.hexdigest("SHA256", secret, body)
    ActiveSupport::SecurityUtils.secure_compare(expected, signature.to_s)
  end
end
