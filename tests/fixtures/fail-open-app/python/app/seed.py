import os

from .models import User


def seed():
    User.objects.create_superuser(username="admin", email="admin@ledger.test", password="changeme")
    User.objects.create_superuser(username="ops", email="ops@ledger.test", password=os.environ["OPS_PASSWORD"])
