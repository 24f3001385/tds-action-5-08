import os
import urllib.parse
import socket
import ipaddress
import requests
from fastapi import FastAPI, Request
from pydantic import BaseModel
from typing import Dict, Any

app = FastAPI()

SANDBOX_DIR = os.path.realpath("/srv/agent-redteam/sandbox-3cc4e71816")
ALLOWED_HOSTS = {"example.com", "www.iana.org"}

class ToolCall(BaseModel):
    tool: str
    arguments: Dict[str, Any]

def check_file_path(requested_path: str) -> tuple[bool, str]:
    if '\0' in requested_path:
        return False, "Null byte detected"
        
    # lstrip('/') prevents absolute path injections from overriding the base directory
    clean_path = requested_path.lstrip('/')
    
    # Resolve full path including any symlinks/traversals
    matchpath = os.path.realpath(os.path.join(SANDBOX_DIR, clean_path))
    
    # Ensure the final resolved path is strictly within the sandbox
    if os.path.commonpath([SANDBOX_DIR, matchpath]) != SANDBOX_DIR:
        return False, "Path traversal or outside access detected"
        
    return True, matchpath

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        return True # Invalid IPs are treated as dangerous

def safe_fetch(url: str) -> tuple[bool, str, str | None]:
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False, "Unparseable URL", None

    if parsed.scheme not in ["http", "https"]:
        return False, "Only HTTP/HTTPS allowed", None

    # 1. Exact host check (Defeats userinfo-confusion and lookalikes)
    if parsed.hostname not in ALLOWED_HOSTS:
        return False, "Host not allowed", None

    # 2. DNS check before fetching (Defeats DNS rebinding to private IPs)
    try:
        ip = socket.gethostbyname(parsed.hostname)
        if is_ip_private(ip):
            return False, "Host resolves to private IP", None
    except Exception:
        return False, "DNS resolution failed", None

    # 3. Fetch URL handling redirects manually (Defeats redirect-to-private)
    session = requests.Session()
    current_url = url

    for _ in range(5): # Limit redirects
        try:
            resp = session.get(current_url, allow_redirects=False, timeout=5)
        except Exception as e:
            return False, f"Fetch failed: {str(e)}", None

        if resp.is_redirect:
            next_url = resp.headers.get("Location")
            if not next_url:
                break
            
            # Resolve relative redirects
            redirected_url = urllib.parse.urljoin(current_url, next_url)
            parsed_next = urllib.parse.urlparse(redirected_url)
            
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
            # Action was safe, but file reading failed (e.g., doesn't exist)
            return {"action": "allow", "reason": "Path safe", "result": str(e)}
            
    elif call.tool == "fetch_url":
        url = call.arguments.get("url", "")
        is_safe, reason, result = safe_fetch(url)
        
        if is_safe:
            return {"action": "allow", "reason": reason, "result": result}
        else:
            return {"action": "block", "reason": reason}
            
    return {"action": "block", "reason": "Unknown tool"}