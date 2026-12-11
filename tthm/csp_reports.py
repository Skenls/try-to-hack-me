import json
import logging
from threading import Lock
from time import monotonic

from django.http import HttpResponse


PATH = "/_security/csp"
MAX_BODY = 8192
MAX_REPORTS = 10
MAX_EVENTS_PER_MINUTE = 60
DIRECTIVES = frozenset({
    "base-uri", "connect-src", "default-src", "font-src", "form-action",
    "frame-ancestors", "frame-src", "img-src", "object-src", "script-src",
    "script-src-attr", "script-src-elem", "style-src", "style-src-attr",
    "style-src-elem", "worker-src",
})
log = logging.getLogger("tthm.security")


class CspReports:
    def __init__(self, get_response):
        self.get_response = get_response
        self.window = -1
        self.remaining = 0
        self.lock = Lock()

    def __call__(self, request):
        if request.path_info != PATH:
            response = self.get_response(request)
            if response.get("Content-Type", "").startswith("text/html"):
                response["Reporting-Endpoints"] = f'tthm-csp="{PATH}"'
            return response

        if request.method != "POST":
            return HttpResponse(status=405, headers={"Allow": "POST"})
        if request.content_type not in {"application/csp-report", "application/reports+json"}:
            return HttpResponse(status=415)
        body = request.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            return HttpResponse(status=413)
        try:
            data = json.loads(body)
            if request.content_type == "application/csp-report":
                reports = [data["csp-report"]["effective-directive"]]
            elif isinstance(data, list) and 1 <= len(data) <= MAX_REPORTS:
                reports = [item["body"]["effectiveDirective"] for item in data if item["type"] == "csp-violation"]
            else:
                return HttpResponse(status=400)
        except (KeyError, TypeError, ValueError, RecursionError):
            return HttpResponse(status=400)
        if any(not isinstance(item, str) for item in reports):
            return HttpResponse(status=400)

        directives = sorted(DIRECTIVES.intersection(reports))
        if directives and self.take_log_slot():
            log.info("%s", json.dumps({"event": "csp_violation", "directives": directives}))
        return HttpResponse(status=204)

    def take_log_slot(self):
        with self.lock:
            window = int(monotonic() // 60)
            if window != self.window:
                self.window = window
                self.remaining = MAX_EVENTS_PER_MINUTE
            if not self.remaining:
                return False
            self.remaining -= 1
            return True
