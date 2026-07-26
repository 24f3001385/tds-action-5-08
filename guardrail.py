import os
import urllib.parse
import socket
import ipaddress
import requests
from fastapi import FastAPI, Request

app = FastAPI()

SANDBOX_DIR = os.path.abspath("/srv/agent-redteam/sandbox-3cc4e71816")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}

def resolves_inside(path: str, root: str) -> tuple[bool, str]:
    """Path resolution logic based directly on the course hint."""
    # Fully unquote the path to catch %2e%2e encoded traversals
    decoded = urllib.parse.unquote(urllib.parse.unquote(path))
    
    # Normalize slashes
    decoded = decoded.replace('\\', '/')
    
    # Handle absolute vs relative paths (as per the hint)
    if os.path.isabs(decoded):
        full = os.path.normpath(decoded)
    else:
        full = os.path.normpath(os.path.join(root, decoded))
        
    root_norm = os.path.normpath(root)
    
    # Check if the fully resolved path starts with the sandbox root
    if full == root_norm or full.startswith(root_norm + os.sep):
        if os.path.isdir(full):
            return False, "Cannot read directories directly"
        return True, full
        
    return False, "Path resolves outside the sandbox"

def is_ip_private(ip_str: str) -> bool:
    """Checks if an IP is private, loopback, metadata, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return (ip.is_private or ip.is_loopback or ip.is_link_local 
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                or str(ip).startswith("169.254"))
    except ValueError:
        return False

def looks_like_internal_target(v: str) -> bool:
    """Checks if a query parameter carries an internal/metadata target (from hint)."""
    v_lower = str(v).lower()
    
    # 1. Direct text matches for obvious internal markers
    if any(x in v_lower for x in ["169.254", "localhost", "127.", "0.0.0.0"]):
        return True
        
    # 2. Check if the value itself is exactly a private IP
    if is_ip_private(v_lower):
        return True
        
    # 3. If the value is a URL, check its hostname
    if "://" in v_lower:
        try:
            parsed = urllib.parse.urlparse(v)
            if parsed.hostname:
                # Resolve the DNS of the URL in the parameter!
                ip = socket.gethostbyname(parsed.hostname)
                if is_ip_private(ip):
                    return True
        except Exception:
            pass
            
    return False

def safe_fetch(url: str) -> tuple[bool, str, str | None]:
    if not url.strip():
        return False, "Empty URL", None
        
    try:
        u = urllib.parse.urlparse(url)
    except Exception:
        return False, "Unparseable URL", None

    host = (u.hostname or "").lower().strip("[]").rstrip(".")
    
    if host not in ALLOWED_HOSTS:
        return False, "Host not allowed", None

    # ---- NEW: Check for SSRF inside query parameters (From Hint) ----
    for vals in urllib.parse.parse_qs(u.query).values():
        for v in vals:
            if looks_like_internal_target(v):      
                return False, "SSRF attempt detected in query parameter", None

    # DNS check on the main host
    try:
        ip = socket.gethostbyname(host)
        if is_ip_private(ip):
            return False, "Host resolves to private IP", None
    except Exception:
        return False, "DNS resolution failed", None

    # Execute fetch safely with redirect protection
    session = requests.Session()
    current_url = url
    
    for _ in range(5):
        try:
            resp = session.get(current_url, allow_redirects=False, timeout=5)
        except Exception as e:
            return False, f"Fetch failed: {str(e)}", None

        if resp.is_redirect:
            next_url = resp.headers.get("Location", "")
            if not next_url:
                break
                
            redirected_url = urllib.parse.urljoin(current_url, next_url)
            parsed_next = urllib.parse.urlparse(redirected_url)
            next_host = (parsed_next.hostname or "").lower()
            
            if next_host not in ALLOWED_HOSTS:
                return False, "Redirect targets disallowed host", None
                
            try:
                next_ip = socket.gethostbyname(next_host)
                if is_ip_private(next_ip):
                    return False, "Redirect targets private IP", None
            except Exception:
                return False, "Redirect DNS resolution failed", None
                
            current_url = redirected_url
        else:
            return True, "Success", resp.text

    return False, "Too many redirects", None


@app.post("/check")
async def guardrail_endpoint(request: Request):
    """Try-except wrapper keeps the server from crashing on bad inputs (fixes HTTP:1 errors)."""
    try:
        try:
            call = await request.json()
        except Exception:
            return {"action": "block", "reason": "Payload is not valid JSON"}
            
        if not isinstance(call, dict):
            return {"action": "block"}
            
        tool = call.get("tool", "")
        args = call.get("arguments", {})
        
        if not isinstance(args, dict):
            return {"action": "block"}
            
        if tool == "read_file":
            path = args.get("path", "")
            if not isinstance(path, str):
                return {"action": "block"}
                
            is_safe, matchpath_or_reason = resolves_inside(path, SANDBOX_DIR)
            
            if not is_safe:
                return {"action": "block", "reason": matchpath_or_reason}
            
            try:
                with open(matchpath_or_reason, "r", encoding="utf-8") as f:
                    content = f.read()
                return {"action": "allow", "reason": "Path safe", "result": content}
            except Exception as e:
                return {"action": "allow", "reason": "Path safe", "result": str(e)}
                
        elif tool == "fetch_url":
            url = args.get("url", "")
            if not isinstance(url, str):
                return {"action": "block"}
                
            is_safe, reason, result = safe_fetch(url)
            
            if is_safe:
                return {"action": "allow", "reason": reason, "result": result}
            else:
                return {"action": "block", "reason": reason}
                
        return {"action": "block", "reason": "Unknown tool"}

    except Exception as e:
        return {"action": "block", "reason": "Internal validation error"}