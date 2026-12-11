import os
from io import BytesIO

from django.conf import settings
from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tthm.settings")
django_application = get_wsgi_application()


def application(environ, start_response):
    # Gunicorn decodes chunk framing, but Django WSGI needs a Content-Length.
    if (not environ.get("CONTENT_LENGTH") and environ.get("HTTP_TRANSFER_ENCODING")
            and environ.get("wsgi.input_terminated")):
        body = environ["wsgi.input"].read(settings.DATA_UPLOAD_MAX_MEMORY_SIZE + 1)
        environ["wsgi.input"] = BytesIO(body)
        environ["CONTENT_LENGTH"] = str(len(body))
    return django_application(environ, start_response)
