"""Defensive HTTP security headers middleware for GatePassPro."""

from __future__ import annotations

from collections.abc import Callable


class SecurityHeadersMiddleware:
    """Attach strict Content-Security-Policy and defensive headers to all responses."""

    def __init__(self, get_response: Callable) -> None:
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault("X-Content-Type-Options", "nosniff")
        response.setdefault("X-Frame-Options", "DENY")
        response.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none';",
        )
        return response
