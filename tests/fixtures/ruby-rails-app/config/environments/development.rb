Rails.application.configure do
  # Safe in development; the matching production setting is not safe.
  config.consider_all_requests_local = true
  config.force_ssl = false
end
