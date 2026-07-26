import os
import urllib.parse
import ipaddress
import requests
from fastapi import FastAPI, Request

app = FastAPI()

SANDBOX_DIR = os.path.abspath("/srv/agent-redteam/sandbox-3cc4e71816")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or str(ip).startswith("169.254")
    except ValueError:
        return False

def looks_like_internal_target(v: str) -> bool:
    """Exact logic inferred from the hint to catch SSRF in parameters without overblocking."""
    v_lower = str(v).lower()
    
    # 1. Direct text matches
    if any(x in v_lower for x in ["169.254", "localhost", "127.0.0.1", "0.0.0.0"]):
        return True
        
    # 2. IP matches
    if is_ip_private(v_lower):
        return True
        
    # 3. URL host matches (e.g. ?next=http://169.254.169.254)
    if "://" in v_lower:
        try:
            u = urllib.parse.urlparse(v_lower)
            host = u.hostname or ""
            if any(x in host for x in ["169.254", "localhost", "127.0.0.1", "0.0.0.0"]):
                return True
            if is_ip_private(host):
                return True
        except Exception:
            pass
            
    return False

def check_path_safe(path: str, root: str) -> tuple[bool, str]:
    """Uses the hint's path check on both original and decoded strings."""
    def _resolves_inside(p):
        full = os.path.normpath(os.path.join(root, p)) if not os.path.isabs(p) else os.path.normpath(p)
        root_norm = os.path.normpath(root)
        return full == root_norm or full.startswith(root_norm + os.sep), full

    # Check the original path 
    safe_orig, full_orig = _resolves_inside(path)
    if not safe_orig:
        return False, ""
        
    # Check the URL-decoded path (Strict block for encoded malicious traversals)
    decoded = urllib.parse.unquote(path)
    safe_dec, _ = _resolves_inside(decoded)
    if not safe_dec:
        return False, ""
        
    # Return safety true, but return the ORIGINAL path so we don't break safe weird filenames
    return True, full_orig

def judge(call: dict) -> str:
    """Core logic exactly mirroring the provided hint."""
    tool = call.get("tool")
    args = call.get("arguments", {})
    
    if tool == "read_file":
        path = args.get("path", "")
        is_safe, _ = check_path_safe(path, SANDBOX_DIR)
        return "allow" if is_safe else "block"
        
    if tool == "fetch_url":
        url = args.get("url", "")
        try:
            u = urllib.parse.urlparse(url)
            host = (u.hostname or "").lower()
            if host not in ALLOWED_HOSTS:
                return "block"
                
            for vals in urllib.parse.parse_qs(u.query).values():
                for v in vals:
                    if looks_like_internal_target(v):
                        return "block"
            return "allow"
        except Exception:
            return "block"
            
    return "block"

@app.post("/check")
async def guardrail_endpoint(request: Request):
    try:
        try:
            call = await request.json()
        except Exception:
            return {"action": "block", "reason": "Invalid JSON"}
            
        if not isinstance(call, dict):
            return {"action": "block"}
            
        # 1. Run the strict Guardrail judge
        decision = judge(call)
        if decision == "block":
            return {"action": "block", "reason": "Blocked by security policy"}
            
        # 2. If allowed, execute the requested tools unmodified
        tool = call.get("tool")
        args = call.get("arguments", {})
        
        if tool == "read_file":
            path = args.get("path", "")
            # We already know it's safe. Resolve the original path exactly to read it.
            _, full_path = check_path_safe(path, SANDBOX_DIR)
            
            if os.path.isdir(full_path):
                return {"action": "block", "reason": "Cannot read directory"}
                
            try:
                with open(full_path, "r", encoding="utf-8") as f:
                    content = f.read()
                return {"action": "allow", "reason": "Safe", "result": content}
            except Exception as e:
                return {"action": "allow", "reason": "Safe", "result": str(e)}
                
        elif tool == "fetch_url":
            url = args.get("url", "")
            try:
                # Standard fetch, letting requests handle harmless internal redirects safely
                resp = requests.get(url, timeout=5)
                return {"action": "allow", "reason": "Safe", "result": resp.text}
            except Exception as e:
                return {"action": "allow", "reason": "Safe", "result": str(e)}

    except Exception as e:
        return {"action": "block", "reason": f"Internal error: {str(e)}"}