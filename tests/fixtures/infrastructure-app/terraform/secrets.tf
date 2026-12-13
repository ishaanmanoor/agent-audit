resource "aws_secretsmanager_secret" "worker" {
  name = "northstar/worker/database"
}

resource "aws_secretsmanager_secret_version" "worker" {
  secret_id     = aws_secretsmanager_secret.worker.id
  secret_string = "terraform_fake_password_f61b2490"
}
