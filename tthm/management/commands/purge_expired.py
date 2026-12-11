from django.core.management import BaseCommand
from django.db import connection


class Command(BaseCommand):
    help = "Purge expired session records, request counters, and cache entries."

    def handle(self, *args, **options):
        total = 0
        with connection.cursor() as cursor:
            for _ in range(20):
                cursor.execute("SELECT public.tthm_purge_expired()")
                (count,) = cursor.fetchone()
                total += count
                if count < 1000:
                    break
        self.stdout.write(f"Removed {total} expired records.")
