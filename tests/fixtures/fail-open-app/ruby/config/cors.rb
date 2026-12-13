Rails.application.config.middleware.insert_before 0, Rack::Cors do
  allow do
    origins ENV.fetch("CORS_ORIGINS", "*")
    resource "*", headers: :any, methods: [:get, :post]
  end

  allow do
    origins ENV.fetch("REPORT_ORIGINS")
    resource "/reports/*", headers: :any, methods: [:get]
  end
end
