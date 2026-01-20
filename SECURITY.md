# Security Policy

This document outlines security practices and recommendations for the Antigravity Workspace Template.

## 🔒 Environment Variables

**Never commit `.env` files to version control!**

API keys, tokens, and credentials in `.env` files must be:
- Added to `.gitignore`
- Never shared publicly
- Rotated if exposed

### Required Secrets Protection

The following environment variables contain sensitive data:
- `GOOGLE_API_KEY` - Google Gemini API credentials
- `OPENAI_API_KEY` - OpenAI API credentials
- All `*_TOKEN`, `*_SECRET`, `*_PASSWORD` variables

These are automatically redacted in logs by the security utilities.

## 🚨 Security Concerns Addressed

### 1. Command Injection Prevention

**Issue**: MCP stdio transport was passing all environment variables to subprocesses.

**Fix**: Sensitive environment variables are now filtered:
```python
# Before (vulnerable)
env={**os.environ, **config.env}

# After (secure)
env={**_get_sanitized_env(), **config.env}
```

### 2. Arbitrary Code Execution in Tool Loading

**Issue**: Dynamically loading Python files from `src/tools/` without validation.

**Fix**: Source code validation before execution:
```python
def _validate_tool_source(tool_file: Path) -> tuple[bool, list[str]]:
    issues = []
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if hasattr(node.func, 'id') and node.func.id in DANGEROUS_FUNCTIONS:
                    issues.append(f"Dangerous function: {node.func.id}")
    except SyntaxError as e:
        issues.append(f"Syntax error: {e}")
    return len(issues) == 0, issues
```

Blocked functions: `eval`, `exec`, `compile`, `__import__`, `open`

### 3. Path Traversal Protection

**Issue**: Memory file path could be manipulated to write outside project directory.

**Fix**: Path validation:
```python
project_root = Path(__file__).resolve().parent.parent
safe_path = Path(memory_file).resolve()

if not safe_path.is_relative_to(project_root):
    raise ValueError("Memory file path is outside project directory")
```

### 4. Error Message Sanitization

**Issue**: Full exception traces leaked internal paths and system information.

**Fix**: Generic error messages:
```python
# Before
observation = f"Error: {exc}"  # Leaks full traceback

# After
observation = f"Error: {type(exc).__name__}"  # Only shows error type
```

### 5. HTTP Transport SSL Verification

**Issue**: MCP HTTP transport didn't verify SSL/TLS certificates.

**Fix**: Certificate verification enabled by default:
```python
ssl_context = ssl.create_default_context()
ssl_context.check_hostname = True
ssl_context.verify_mode = ssl.CERT_REQUIRED
```

## 🛡️ Security Features

### Rate Limiting

Prevents abuse by limiting tool calls:
```python
rate_limiter = RateLimiter(max_calls=100, period=60)
if rate_limiter.allow():
    execute_tool()
```

### Audit Logging

All security-sensitive operations are logged:
```python
SecurityLogger.log_tool_execution(tool_name, args, user)
SecurityLogger.log_mcp_connection(server_name, success, details)
```

### Input Validation

User inputs are validated and sanitized:
```python
sanitized_path = InputValidator.sanitize_path(path, base_dir)
if InputValidator.contains_sensitive_data(text):
    raise ValueError("Potentially sensitive data detected")
```

### Execution Timeout

Prevents infinite loops in tool execution:
```python
timeout = ExecutionTimeout(timeout_seconds=30)
timeout.execute_with_timeout(expensive_function)
```

## 📋 Production Recommendations

### 1. Use Docker Sandbox
```bash
SANDBOX_TYPE=docker
DOCKER_NETWORK_ENABLED=false
DOCKER_MEMORY_LIMIT=512m
```

### 2. Restrict MCP Servers
```python
MCPServerAllowlist(custom_allowlist={
    "github": "GitHub integration",
    "filesystem": "File operations",
})
```

### 3. Enable Strict Mode
```bash
STRICT_SANDBOX_MODE=true
RATE_LIMIT_MAX_CALLS=50
```

### 4. Regular Secret Rotation

Rotate API keys every 30-90 days.

### 5. Monitor Security Logs

Check `security.log` for:
- Repeated tool failures
- Unauthorized MCP connections
- Suspicious input patterns

## 🔐 File Permissions

Ensure proper file permissions:
```bash
# .env should be readable only by owner
chmod 600 .env

# security.log should be writeable but not world-readable
chmod 640 security.log
```

## 📞 Reporting Security Issues

If you discover a security vulnerability, please:
1. Do NOT open a public issue
2. Email the maintainers directly
3. Provide detailed reproduction steps
4. Allow time for remediation before disclosure

## ✅ Security Checklist

- [ ] `.env` is in `.gitignore`
- [ ] API keys are rotated regularly
- [ ] Docker sandbox is enabled
- [ ] Network access is disabled in sandbox
- [ ] MCP server allowlist is configured
- [ ] Security logs are monitored
- [ ] Rate limiting is enabled
- [ ] Tool source validation is active
