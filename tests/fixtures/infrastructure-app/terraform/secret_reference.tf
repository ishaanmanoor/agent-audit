data "aws_secretsmanager_secret" "catalog" {
  name = "northstar/catalog/database"
}

resource "aws_ecs_task_definition" "catalog" {
  family = "northstar-catalog"
  container_definitions = jsonencode([{
    name      = "catalog"
    image     = "registry.example.test/northstar/catalog:4.8.1"
    secrets   = [{ name = "DATABASE_PASSWORD", valueFrom = data.aws_secretsmanager_secret.catalog.arn }]
    essential = true
  }])
}
