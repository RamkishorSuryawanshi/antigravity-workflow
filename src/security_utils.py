"""
Security utilities for the Antigravity workspace.
Provides rate limiting, input validation, and security helpers.
"""

import os
import re
import logging
from datetime import datetime, timedelta
from collections import deque
from typing import Any, Dict, Optional
from pathlib import Path


logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)


class SecurityLogger:
    """Audit logging for security-sensitive operations."""

    @staticmethod
    def log_tool_execution(tool_name: str, args: Dict, user: str = "system"):
        sanitized_args = {
            k: "[REDACTED]"
            if any(
                secret in k.lower()
                for secret in [
                    "key",
                    "token",
                    "secret",
                    "password",
                    "auth",
                    "credential",
                ]
            )
            else v
            for k, v in args.items()
        }
        logging.info(f"Tool execution: {tool_name} by {user} - args: {sanitized_args}")

    @staticmethod
    def log_mcp_connection(server_name: str, success: bool, details: str = ""):
        status = "SUCCESS" if success else "FAILED"
        logging.info(f"MCP connection: {server_name} - {status} - {details}")

    @staticmethod
    def log_security_event(event_type: str, details: str):
        logging.warning(f"SECURITY EVENT: {event_type} - {details}")


class RateLimiter:
    """Rate limiter to prevent abuse."""

    def __init__(self, max_calls: int = 100, period: int = 60):
        self.max_calls = max_calls
        self.period = timedelta(seconds=period)
        self.calls = deque()

    def allow(self) -> bool:
        now = datetime.now()
        while self.calls and now - self.calls[0] > self.period:
            self.calls.popleft()
        if len(self.calls) < self.max_calls:
            self.calls.append(now)
            return True
        return False

    def get_remaining(self) -> int:
        now = datetime.now()
        while self.calls and now - self.calls[0] > self.period:
            self.calls.popleft()
        return self.max_calls - len(self.calls)


class InputValidator:
    """Validate and sanitize user inputs."""

    SENSITIVE_KEY_PATTERN = re.compile(
        r"(api_?key|auth_?token|secret|password|credential|access_?token)",
        re.IGNORECASE,
    )

    @staticmethod
    def sanitize_path(path: str, base_dir: Path) -> Optional[Path]:
        """Validate that a path is within the allowed directory."""
        try:
            safe_path = (base_dir / path).resolve()
            if safe_path.is_relative_to(base_dir):
                return safe_path
            return None
        except (ValueError, OSError):
            return None

    @staticmethod
    def sanitize_api_key(key: str) -> str:
        """Mask sensitive API keys in logs."""
        if len(key) > 8:
            return key[:4] + "*" * (len(key) - 8) + key[-4:]
        return "****"

    @staticmethod
    def contains_sensitive_data(text: str) -> bool:
        """Check if text potentially contains sensitive data."""
        return bool(InputValidator.SENSITIVE_KEY_PATTERN.search(text))

    @staticmethod
    def sanitize_for_log(data: Dict[str, Any]) -> Dict[str, Any]:
        """Remove sensitive fields from dictionaries before logging."""
        return {
            k: "[REDACTED]" if InputValidator.SENSITIVE_KEY_PATTERN.search(k) else v
            for k, v in data.items()
        }


class ExecutionTimeout:
    """Timeout protection for tool execution."""

    def __init__(self, timeout_seconds: int = 30):
        self.timeout_seconds = timeout_seconds

    def execute_with_timeout(self, func, *args, **kwargs):
        """Execute a function with timeout protection."""
        import threading

        result: Any = None
        exception: Optional[Exception] = None

        def worker():
            nonlocal result, exception
            try:
                result = func(*args, **kwargs)
            except Exception as e:
                exception = e

        thread = threading.Thread(target=worker)
        thread.daemon = True
        thread.start()
        thread.join(timeout=self.timeout_seconds)

        if thread.is_alive():
            raise TimeoutError(f"Execution exceeded {self.timeout_seconds} seconds")

        if exception:
            raise exception

        return result


class MCPServerAllowlist:
    """Restrict MCP servers to an allowlist."""

    DEFAULT_ALLOWLIST = {
        "github": "GitHub MCP server",
        "filesystem": "Filesystem MCP server",
        "database": "Database MCP server",
    }

    def __init__(self, custom_allowlist: Optional[Dict[str, str]] = None):
        self.allowlist = custom_allowlist or self.DEFAULT_ALLOWLIST

    def is_allowed(self, server_name: str) -> bool:
        return server_name in self.allowlist

    def get_warning(self, server_name: str) -> str:
        if server_name in self.allowlist:
            return ""
        return (
            f"Warning: MCP server '{server_name}' is not in the allowlist. "
            f"Allowed servers: {', '.join(self.allowlist.keys())}"
        )


SANDBOX_CONFIG = {
    "type": os.getenv("SANDBOX_TYPE", "docker"),
    "timeout_seconds": int(os.getenv("SANDBOX_TIMEOUT_SEC", "30")),
    "max_output_kb": int(os.getenv("SANDBOX_MAX_OUTPUT_KB", "64")),
    "docker": {
        "image": os.getenv("DOCKER_IMAGE", "antigravity-sandbox:latest"),
        "network_enabled": os.getenv("DOCKER_NETWORK_ENABLED", "false").lower()
        == "true",
        "cpu_limit": float(os.getenv("DOCKER_CPU_LIMIT", "1.0")),
        "memory_limit": os.getenv("DOCKER_MEMORY_LIMIT", "512m"),
    },
}
