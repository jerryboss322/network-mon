"""Plugin runtime router re-export.

The SSO module owns both routers so their shared authentication dependencies and
in-process state can live together; this module exposes the plugin router under
its own import name for the master router registry.
"""

from app.api.v1.sso import plugin_router

__all__ = ["plugin_router"]
