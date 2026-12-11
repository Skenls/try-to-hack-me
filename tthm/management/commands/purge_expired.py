from django.core.management import BaseCommand, call_command
from django.utils import timezone

from tthm.models import RateWindow


class Command(BaseCommand):
    help = "Purge expired session records and expired request counters."

    def handle(self, *args, **options):
        call_command("clearsessions")
        total = 0
        while buckets := list(RateWindow.objects.filter(expires_at__lt=timezone.now()).values_list("pk", flat=True)[:1000]):
            count, _ = RateWindow.objects.filter(pk__in=buckets).delete()
            total += count
        self.stdout.write(f"Removed {total} expired rate windows.")
