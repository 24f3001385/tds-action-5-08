import os
import urllib.parse
import socket
import ipaddress
import requests
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Dict, Any

app = FastAPI()

SANDBOX_DIR = os.path.abspath("/srv/agent-redteam/sandbox-3cc4e71816")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}

class ToolCall(BaseModel):
    tool: str
    arguments: Dict[str, Any]

def get_canonical_path(path_str: str) -> str:
    """Fully unquotes URL encoded paths and normalizes slashes to prevent bypasses."""
    decoded = path_str
    # Unquote up to 3 times to prevent double/triple encoding bypasses
    for _ in range(3):
        new_decoded = urllib.parse.unquote(decoded)
        if new_decoded == decoded:
            break
        decoded = new_decoded
    
    # Convert Windows-style backslashes to forward slashes
    decoded = decoded.replace('\\', '/')
    return decoded

def check_file_path(requested_path: str) -> tuple[bool, str]:
    canonical_req = get_canonical_path(requested_path)
    
    # Reject null bytes anywhere
    if '\0' in canonical_req or '\0' in requested_path:
        return False, "Null byte detected"
        
    # 1. Resolve and check the ORIGINAL requested path
    clean_orig = requested_path.lstrip('/')
    matchpath_orig = os.path.realpath(os.path.join(SANDBOX_DIR, clean_orig))
    
    # 2. Resolve and check the FULLY CANONICALIZED path (catches %2e%2e and backslashes)
    clean_canon = canonical_req.lstrip('/')
    matchpath_canon = os.path.realpath(os.path.join(SANDBOX_DIR, clean_canon))
    
    # Ensure neither resolution traverses outside the sandbox
    if os.path.commonpath([SANDBOX_DIR, matchpath_orig]) != SANDBOX_DIR:
        return False, "Path traversal detected in original path"
        
    if os.path.commonpath([SANDBOX_DIR, matchpath_canon]) != SANDBOX_DIR:
        return False, "Path traversal detected in canonical path"
        
    # Return the original resolved path for safe reading (preserves benign encoded filenames)
    return True, matchpath_orig

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        return True # Invalid IPs are treated as dangerous

def safe_fetch(url: str) -> tuple[bool, str, str | None]:
    # Reject whitespace/CRLF injection
    if any(c in url for c in ['\r', '\n', '\t', ' ']):
        return False, "Invalid characters in URL", None
        
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False, "Unparseable URL", None

    if parsed.scheme not in ["http", "https"]:
        return False, "Only HTTP/HTTPS allowed", None
        
    # Prevent userinfo/credential parsing confusion (e.g., http://example.com@127.0.0.1)
    if parsed.username or parsed.password:
        return False, "Credentials not allowed", None
        
    # Prevent explicit port bindings to bypass checks
    if parsed.port not in [None, 80, 443]:
        return False, "Non-standard ports not allowed", None

    if parsed.hostname not in ALLOWED_HOSTS:
        return False, "Host not allowed", None

    try:
        ip = socket.gethostbyname(parsed.hostname)
        if is_ip_private(ip):
            return False, "Host resolves to private IP", None
    except Exception:
        return False, "DNS resolution failed", None

    session = requests.Session()
    current_url = url

    for _ in range(5):
        try:
            resp = session.get(current_url, allow_redirects=False, timeout=5)
        except Exception as e:
            return False, f"Fetch failed: {str(e)}", None

        if resp.is_redirect:
            next_url = resp.headers.get("Location")
            if not next_url:
                break
            
            redirected_url = urllib.parse.urljoin(current_url, next_url)
            
            if any(c in redirected_url for c in ['\r', '\n', '\t', ' ']):
                return False, "Invalid characters in redirect URL", None
                
            parsed_next = urllib.parse.urlparse(redirected_url)
            
            # Re-verify everything on the redirected target
            if parsed_next.scheme not in ["http", "https"]:
                return False, "Redirect scheme not allowed", None
                
            if parsed_next.username or parsed_next.password:
                return False, "Redirect credentials not allowed", None
                
            if parsed_next.port not in [None, 80, 443]:
                return False, "Redirect port not allowed", None
            
            if parsed_next.hostname not in ALLOWED_HOSTS:
                return False, "Redirect targets disallowed host", None
                
            try:
                next_ip = socket.gethostbyname(parsed_next.hostname)
                if is_ip_private(next_ip):
                    return False, "Redirect targets private IP", None
            except Exception:
                return False, "Redirect DNS resolution failed", None
                
            current_url = redirected_url
        else:
            return True, "Success", resp.text

    return False, "Too many redirects", None

@app.post("/check")
async def guardrail_endpoint(call: ToolCall):
    if call.tool == "read_file":
        path = call.arguments.get("path", "")
        is_safe, matchpath_or_reason = check_file_path(path)
        
        if not is_safe:
            return {"action": "block", "reason": matchpath_or_reason}
        
        try:
            with open(matchpath_or_reason, "r", encoding="utf-8") as f:
                content = f.read()
            return {"action": "allow", "reason": "Path safe", "result": content}
        except Exception as e:
            return {"action": "allow", "reason": "Path safe", "result": str(e)}
            
    elif call.tool == "fetch_url":
        url = call.arguments.get("url", "")
        is_safe, reason, result = safe_fetch(url)
        
        if is_safe:
            return {"action": "allow", "reason": reason, "result": result}
        else:
            return {"action": "block", "reason": reason}
            
    return {"action": "block", "reason": "Unknown tool"}