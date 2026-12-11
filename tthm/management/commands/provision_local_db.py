import os
from pathlib import Path

from django.conf import settings
from django.core.management import BaseCommand, CommandError
from django.db import connection, transaction
from psycopg import sql


class Command(BaseCommand):
    help = "Provision distinct runtime roles for the localhost Compose deployment."

    def handle(self, *args, **options):
        if not settings.LOCAL or settings.ADMIN_SITE or connection.settings_dict["NAME"] != "tthm":
            raise CommandError("This command applies only to the local Compose database.")

        role_secrets = {
            "tthm_web": os.environ.get("TTHM_LOCAL_WEB_DB_PASSWORD"),
            "tthm_operator": os.environ.get("TTHM_LOCAL_ADMIN_DB_PASSWORD"),
            "tthm_maintenance": os.environ.get("TTHM_LOCAL_MAINTENANCE_DB_PASSWORD"),
        }
        owner_password = connection.settings_dict["PASSWORD"]
        if not all(role_secrets.values()) or len({owner_password, *role_secrets.values()}) != len(role_secrets) + 1:
            raise CommandError("Set distinct database passwords for the owner and all service roles.")

        grants = Path(settings.BASE_DIR, "deploy", "permissions.sql").read_text()
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [346277605054])
            for role, password in role_secrets.items():
                cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", [role])
                if not cursor.fetchone():
                    cursor.execute(sql.SQL("CREATE ROLE {}").format(sql.Identifier(role)))
                cursor.execute(sql.SQL(
                    "ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                    "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
                ).format(sql.Identifier(role), sql.Literal(password)))
            cursor.execute(grants)
            # The localhost runserver checks migration state at startup.
            cursor.execute("GRANT SELECT ON django_migrations TO tthm_web, tthm_operator")
            cursor.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tthm_operatorsession TO tthm_operator")
            cursor.execute(Path(settings.BASE_DIR, "deploy", "maintenance-permissions.sql").read_text())
