from typing import Any
class HttpRequest:
    GET: Any
    POST: Any
    COOKIES: Any
    FILES: Any
    META: Any
    headers: Any
    body: Any
    path: Any
def __getattr__(name: str) -> Any: ...
