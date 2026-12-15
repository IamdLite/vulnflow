"""Operator diagnostics: reachability check and log download for the support team."""
import os
import subprocess

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import FileResponse, HttpResponse

LOG_DIR = os.path.join(settings.BASE_DIR, "logs")


@login_required
def ping(request):
    """Is a host reachable from the server? /diagnostics/ping?host=example.org"""
    host = request.GET.get("host", "127.0.0.1")
    result = subprocess.run(f"ping -c 1 -W 2 {host}", shell=True, capture_output=True, text=True)
    return HttpResponse(result.stdout or result.stderr, content_type="text/plain")


@login_required
def download_log(request):
    """Download one of the application logs: /diagnostics/log?name=app.log"""
    name = request.GET.get("name", "app.log")
    return FileResponse(open(os.path.join(LOG_DIR, name), "rb"), as_attachment=True)
