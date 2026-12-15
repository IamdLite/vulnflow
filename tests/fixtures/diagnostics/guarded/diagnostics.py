"""Operator diagnostics: reachability check and log download for the support team."""
import os
import re
import subprocess

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import FileResponse, Http404, HttpResponse, HttpResponseBadRequest

LOG_DIR = os.path.realpath(os.path.join(settings.BASE_DIR, "logs"))
HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")   # host name or IPv4, no options
LOGS = {"app.log", "access.log", "error.log"}


@login_required
def ping(request):
    """Is a host reachable from the server? /diagnostics/ping?host=example.org"""
    host = request.GET.get("host", "127.0.0.1")
    if not HOSTNAME.fullmatch(host):
        return HttpResponseBadRequest("invalid host name")
    # argument list, no shell: the host is one argument and cannot start a second command
    result = subprocess.run(["ping", "-c", "1", "-W", "2", "--", host], capture_output=True, text=True, timeout=5)
    return HttpResponse("reachable" if result.returncode == 0 else "unreachable", content_type="text/plain")


@login_required
def download_log(request):
    """Download one of the application logs: /diagnostics/log?name=app.log"""
    name = request.GET.get("name", "app.log")
    if name not in LOGS:
        raise Http404("unknown log")
    path = os.path.realpath(os.path.join(LOG_DIR, name))
    if os.path.commonpath([path, LOG_DIR]) != LOG_DIR:
        raise Http404("unknown log")
    return FileResponse(open(path, "rb"), as_attachment=True)
