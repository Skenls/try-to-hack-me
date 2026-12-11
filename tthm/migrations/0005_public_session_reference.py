from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("sessions", "0001_initial"),
        ("tthm", "0004_shared_cache_and_login_prefix"),
    ]

    operations = [
        migrations.RunSQL(
            "CREATE INDEX tthm_public_session_reference_idx ON public.django_session "
            "(pg_catalog.sha256(('tthm:session:v1:' || session_key)::bytea));",
            "DROP INDEX public.tthm_public_session_reference_idx;",
        ),
    ]
