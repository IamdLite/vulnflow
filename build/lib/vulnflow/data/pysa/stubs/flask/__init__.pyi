from typing import Any
class Request:
    args: Any
    form: Any
    values: Any
    cookies: Any
    headers: Any
    files: Any
    data: Any
    json: Any
    view_args: Any
    path: Any
    url: Any
    def get_json(self, *a: Any, **k: Any) -> Any: ...
    def get_data(self, *a: Any, **k: Any) -> Any: ...
request: Request
def __getattr__(name: str) -> Any: ...
