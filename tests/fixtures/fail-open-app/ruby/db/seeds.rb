User.create!(email: "admin@ledger.test", role: "admin", password: "password")
User.create!(email: "ops@ledger.test", role: "admin", password: ENV.fetch("OPS_PASSWORD"))
