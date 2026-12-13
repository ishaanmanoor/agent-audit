Rails.application.configure do
  config.consider_all_requests_local = true
  config.force_ssl = false
  config.x.payments_api_key = "sk_live_fake_fixture_key_0123456789"
  config.x.reporting_api_key = Rails.application.credentials.dig(:reporting, :api_key)
end
