"""zasp-firewall Python package public exports."""

from zasp_firewall.api import on_block, protect, set_agent, set_tenant, set_user
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware

__version__ = "0.1.0"

__all__ = [
    "FirewallBlockedError",
    "ZaspASGIFirewallMiddleware",
    "__version__",
    "on_block",
    "protect",
    "set_agent",
    "set_tenant",
    "set_user",
]
