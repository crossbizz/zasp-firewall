"""Web framework middleware for zasp-firewall."""

from zasp_firewall.middleware.asgi import ZaspASGIFirewallMiddleware

__all__ = ["ZaspASGIFirewallMiddleware"]
