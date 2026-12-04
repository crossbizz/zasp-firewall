"""zasp-firewall Python package public exports."""

from zasp_firewall.api import on_block, protect, set_agent, set_tenant, set_user, shutdown
from zasp_firewall.doctor import DoctorReport, run_doctor
from zasp_firewall.errors import FirewallBlockedError
from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware

__version__ = "0.1.0"

__all__ = [
    "DoctorReport",
    "FirewallBlockedError",
    "ZaspASGIFirewallMiddleware",
    "__version__",
    "on_block",
    "protect",
    "run_doctor",
    "set_agent",
    "set_tenant",
    "set_user",
    "shutdown",
]
