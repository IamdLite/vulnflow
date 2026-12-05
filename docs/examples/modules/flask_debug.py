"""Example user module. Copy it to ~/.config/vulnflow/modules/ and run: vulnflow modules test user/flask/debug"""
from vulnflow.modules import Ctx, detector, hit


@detector("user/flask/debug", "Flask debugger switched on", "CWE-489", "high", "high",
          bad=("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",),
          good=("from flask import Flask\napp = Flask(__name__)\napp.run()\n",))
def flask_debug(ctx: Ctx):
    """The Werkzeug debugger gives anyone who reaches an error page a Python console."""
    if not ctx.imports("flask"):
        return
    for call in ctx.calls:
        if ctx.name(call.func).endswith(".run") and ctx.is_true(ctx.kw(call, "debug")):
            yield hit(call, "debug=True in app.run().")
