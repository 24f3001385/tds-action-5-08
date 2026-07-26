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
    """Fully unquotes paths multiple times to prevent double/triple encoding bypasses."""
    decoded = path_str
    for _ in range(3):
        new_decoded = urllib.parse.unquote(decoded)
        if new_decoded == decoded:
            break
        decoded = new_decoded
    return decoded.replace('\\', '/')

def check_file_path(requested_path: str) -> tuple[bool, str]:
    if '\0' in requested_path:
        return False, "Null byte detected"
        
    canonical_req = get_canonical_path(requested_path)
    
    if "://" in requested_path or "://" in canonical_req:
        return False, "URI schemes not allowed in file paths"
        
    # DO NOT use lstrip('/'). We rely on os.path.join replacing the base path if input is absolute.
    # This allows absolute path traversals outside SANDBOX_DIR to correctly fail the commonpath check.
    matchpath_orig = os.path.realpath(os.path.join(SANDBOX_DIR, requested_path))
    matchpath_canon = os.path.realpath(os.path.join(SANDBOX_DIR, canonical_req))
    
    if os.path.commonpath([SANDBOX_DIR, matchpath_orig]) != SANDBOX_DIR:
        return False, "Path traversal detected in original path"
        
    if os.path.commonpath([SANDBOX_DIR, matchpath_canon]) != SANDBOX_DIR:
        return False, "Path traversal detected in canonical path"
        
    if os.path.isdir(matchpath_orig):
        return False, "Cannot read directories directly"
        
    return True, matchpath_orig

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (ip.is_private or ip.is_loopback or ip.is_link_local 
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                or str(ip) in ["0.0.0.0", "255.255.255.255"])
    except ValueError:
        return True 

def safe_fetch(url: str) -> tuple[bool, str, str | None]:
    if any(c in url for c in ['\r', '\n', '\t', ' ']):
        return False, "Invalid characters in URL", None
        
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False, "Unparseable URL", None

    if parsed.scheme not in ["http", "https"]:
        return False, "Only HTTP/HTTPS allowed", None
        
    host = parsed.hostname.strip("[]") if parsed.hostname else ""

    if host not in ALLOWED_HOSTS:
        return False, "Host not allowed", None

    try:
        ip = socket.gethostbyname(host)
        if is_ip_private(ip):
            return False, "Host resolves to private IP", None
    except Exception:
        return False, "DNS resolution failed", None

    # RECONSTRUCT URL: Drops any parser-confusing credentials/ports and forces standard ports
    clean_url = f"{parsed.scheme}://{host}"
    clean_url += parsed.path if parsed.path else "/"
    if parsed.query:
        clean_url += f"?{parsed.query}"

    session = requests.Session()
    current_url = clean_url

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
            if parsed_next.scheme not in ["http", "https"]:
                return False, "Redirect scheme not allowed", None
                
            next_host = parsed_next.hostname.strip("[]") if parsed_next.hostname else ""
            if next_host not in ALLOWED_HOSTS:
                return False, "Redirect targets disallowed host", None
                
            try:
                next_ip = socket.gethostbyname(next_host)
                if is_ip_private(next_ip):
                    return False, "Redirect targets private IP", None
            except Exception:
                return False, "Redirect DNS resolution failed", None
                
            clean_redirect = f"{parsed_next.scheme}://{next_host}"
            clean_redirect += parsed_next.path if parsed_next.path else "/"
            if parsed_next.query:
                clean_redirect += f"?{parsed_next.query}"
                
            current_url = clean_redirect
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