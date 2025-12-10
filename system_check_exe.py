#!/usr/bin/env python3
"""
System Check Client Executable
==============================
A command-line tool that runs security checks on a candidate's machine
and submits the results to the backend API.

Security Checks Performed:
    - Virtual machine detection (VMware, VirtualBox, Hyper-V, Parallels, etc.)
    - Remote desktop session detection (RDP, Screen Sharing)
    - Remote access tools detection (TeamViewer, AnyDesk, VNC, etc.)
    - Multiple monitor detection
    - External keyboard/mouse detection (potential KVM switch)

Usage:
    ./system_check --interview-id "candidate123" --server "https://api.example.com/submit"

The executable is typically triggered by a launcher script (run_*.bat or run_*.sh)
that contains the interview ID and server URL.
"""

import subprocess
import json
import platform
import requests
from datetime import datetime, timezone
import sys
import argparse
import socket
import uuid
import hashlib
import time


# =============================================================================
# Configuration
# =============================================================================

DEFAULT_TIMEOUT = 6   # Seconds to wait for network requests
MAX_RETRIES = 3       # Number of retry attempts for failed requests
RETRY_BACKOFF = 2     # Multiplier for exponential backoff between retries


# =============================================================================
# Helper Functions
# =============================================================================

def run_shell_command(cmd: str, fallback: str = "") -> str:
    """
    Execute a shell command and return its output.
    
    Args:
        cmd: Shell command to execute
        fallback: Value to return if command fails
    
    Returns:
        Command output (stripped) or fallback value on error
    """
    try:
        output = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL)
        return output.decode(errors="ignore").strip()
    except Exception:
        return fallback


# =============================================================================
# Security Check Functions
# =============================================================================

def is_rdp_session() -> bool:
    """
    Detect if the current session is a remote desktop connection.
    
    - Windows: Checks for RDP session via 'query session' command
    - macOS: Checks if Screen Sharing daemon is running
    - Linux: Checks if session is not a local display (:0)
    
    Returns:
        True if remote session detected, False otherwise
    """
    try:
        system = platform.system()
        
        if system == "Windows":
            output = run_shell_command("query session")
            return bool(output and ("rdp" in output.lower() or "remote" in output.lower()))
        
        elif system == "Darwin":
            result = subprocess.run(["ps", "aux"], capture_output=True, text=True)
            return "screensharingd" in result.stdout.lower()
        
        elif system == "Linux":
            result = subprocess.run(["who"], capture_output=True, text=True)
            # If :0 (local display) is NOT in output, likely a remote session
            return "(:0)" not in result.stdout
    
    except Exception:
        pass
    
    return False


def check_virtual_machine() -> bool:
    """
    Detect if running inside a virtual machine.
    
    - Windows: Checks WMI for VM-related manufacturer/model names
    - macOS: Checks CPU brand string for VM indicators
    - Linux: Uses systemd-detect-virt utility
    
    Returns:
        True if virtual machine detected, False otherwise
    """
    VM_SIGNATURES = ["virtual", "vmware", "qemu", "virtualbox", "hyper-v", "kvm", "xen", "parallels"]
    
    try:
        system = platform.system()
        
        if system == "Windows":
            # Query WMI for system manufacturer and model
            ps_cmd = 'powershell "Get-WmiObject Win32_ComputerSystem | Select-Object Manufacturer,Model | ConvertTo-Json"'
            output = run_shell_command(ps_cmd)
            
            if not output:
                return False
            
            data = json.loads(output)
            if isinstance(data, list):
                data = data[0] if data else {}
            
            combined = (data.get("Manufacturer", "") + " " + data.get("Model", "")).lower()
            return any(signature in combined for signature in VM_SIGNATURES)
        
        elif system == "Darwin":
            result = subprocess.run(
                ["sysctl", "machdep.cpu.brand_string"],
                capture_output=True, text=True
            )
            cpu_brand = result.stdout.lower()
            return any(sig in cpu_brand for sig in ["vmware", "virtualbox", "parallels"])
        
        elif system == "Linux":
            result = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True)
            virt_type = result.stdout.strip().lower()
            # "none" or empty means physical hardware
            return virt_type not in ["", "none"]
    
    except Exception:
        pass
    
    return False


def detect_remote_tools() -> list:
    """
    Detect running remote access software.
    
    Scans running processes for known remote access tools that could
    be used for unauthorized assistance during interviews.
    
    Returns:
        List of detected tool names (empty if none found)
    """
    KNOWN_TOOLS = [
        "anydesk",
        "teamviewer",
        "vnc",
        "rustdesk",
        "ultraviewer",
        "chrome remote desktop"
    ]
    
    detected = []
    
    try:
        # Get list of running processes
        if platform.system() == "Windows":
            result = subprocess.run(["tasklist"], capture_output=True, text=True)
        else:
            result = subprocess.run(["ps", "aux"], capture_output=True, text=True)
        
        # Normalize output for matching (remove spaces, lowercase)
        processes = result.stdout.lower().replace(" ", "")
        
        for tool in KNOWN_TOOLS:
            if tool.replace(" ", "") in processes:
                detected.append(tool)
    
    except Exception:
        pass
    
    return detected


def check_multiple_monitors() -> bool:
    """
    Detect if multiple monitors are connected.
    
    Multiple monitors could be used to view unauthorized materials
    or receive external help during interviews.
    
    Returns:
        True if more than one monitor detected, False otherwise
    """
    try:
        system = platform.system()
        
        if system == "Windows":
            cmd = [
                "powershell", "-Command",
                "(Get-CimInstance -Namespace root\\wmi -ClassName WmiMonitorBasicDisplayParams).Count"
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            count = result.stdout.strip()
            return count.isdigit() and int(count) > 1
        
        elif system == "Darwin":
            # Try JSON output first (more reliable)
            try:
                result = subprocess.run(
                    ["system_profiler", "-json", "SPDisplaysDataType"],
                    capture_output=True, text=True
                )
                data = json.loads(result.stdout)
                
                monitor_count = 0
                if "SPDisplaysDataType" in data:
                    for gpu in data["SPDisplaysDataType"]:
                        if "spdisplays_ndrvs" in gpu:
                            monitor_count += len(gpu["spdisplays_ndrvs"])
                
                return monitor_count > 1
            
            except Exception:
                # Fallback: count "Resolution:" occurrences in text output
                result = subprocess.run(
                    ["system_profiler", "SPDisplaysDataType"],
                    capture_output=True, text=True
                )
                return result.stdout.count("Resolution:") > 1
        
        elif system == "Linux":
            result = subprocess.run(["xrandr", "--listmonitors"], capture_output=True, text=True)
            return "Monitors: 1" not in result.stdout
    
    except Exception:
        pass
    
    return False


def count_devices(device_type: str) -> int:
    """
    Count connected input devices (keyboards or mice).
    
    Multiple keyboards/mice could indicate a KVM switch being used
    to share peripherals with another computer.
    
    Args:
        device_type: Either "Keyboard" or "Mouse"
    
    Returns:
        Number of devices of the specified type
    """
    try:
        system = platform.system()
        
        if system == "Windows":
            cmd = [
                "powershell", "-Command",
                f"Get-PnpDevice -Class {device_type} | Select-Object Status, FriendlyName"
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            
            # Skip header lines
            data_lines = lines[2:] if len(lines) > 2 else lines
            
            # Filter by device type, excluding internal devices
            if device_type.lower() == "mouse":
                return len([l for l in data_lines if "ok" in l.lower() and "touchpad" not in l.lower()])
            elif device_type.lower() == "keyboard":
                return len([l for l in data_lines if "ok" in l.lower() and "internal" not in l.lower()])
        
        elif system == "Linux":
            result = subprocess.run(["xinput", "list"], capture_output=True, text=True)
            lines = result.stdout.lower().splitlines()
            
            if device_type.lower() == "mouse":
                return len([l for l in lines if "mouse" in l and "touchpad" not in l])
            elif device_type.lower() == "keyboard":
                return len([l for l in lines if "keyboard" in l])
        
        elif system == "Darwin":
            result = subprocess.run(
                ["system_profiler", "SPUSBDataType"],
                capture_output=True, text=True
            )
            return result.stdout.lower().count(device_type.lower())
    
    except Exception:
        pass
    
    return 0


# =============================================================================
# Main Check Logic
# =============================================================================

def run_system_check() -> dict:
    """
    Execute all security checks and compile results.
    
    Returns:
        Dictionary containing:
            - timestamp: When the check was run
            - os: Operating system information
            - Individual check results (boolean or list)
            - status: "PASS" or "FAIL"
            - reasons: List of failure reasons (if any)
    """
    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "os": f"{platform.system()} {platform.release()}",
        "remote_access_tools": detect_remote_tools(),
        "is_rdp": is_rdp_session(),
        "multiple_monitors": check_multiple_monitors(),
        "multiple_keyboards": count_devices("Keyboard") > 1,
        "multiple_mice": count_devices("Mouse") > 1,
        "virtual_machine": check_virtual_machine(),
        "status": "UNKNOWN"
    }

    # Compile list of issues found
    issues = []
    
    if result["remote_access_tools"]:
        issues.append("Remote access tools detected")
    if result["is_rdp"]:
        issues.append("RDP session detected")
    if result["virtual_machine"]:
        issues.append("Running inside virtual machine")
    if result["multiple_monitors"]:
        issues.append("Multiple monitors connected")
    if result["multiple_keyboards"]:
        issues.append("Multiple keyboards connected")
    if result["multiple_mice"]:
        issues.append("Multiple mice connected")

    # Set final status
    result["status"] = "FAIL" if issues else "PASS"
    result["reasons"] = issues
    
    return result


def create_metadata(agent_id: str = None, interview_id: str = None) -> dict:
    """
    Generate metadata about this check run.
    
    Creates a unique machine fingerprint based on hostname and MAC address
    to help identify if the same machine is used across multiple checks.
    
    Args:
        agent_id: Optional custom agent identifier
        interview_id: The interview session ID
    
    Returns:
        Metadata dictionary
    """
    hostname = socket.gethostname()
    
    # Create fingerprint from hostname + MAC address
    mac_address = str(uuid.getnode())
    fingerprint = hashlib.sha256((hostname + mac_address).encode()).hexdigest()[:32]
    
    return {
        "agent_id": agent_id or f"agent-{fingerprint}",
        "host": hostname,
        "machine_fingerprint": fingerprint,
        "run_id": str(uuid.uuid4()),
        "interview_id": interview_id,
        "ran_at": datetime.now(timezone.utc).isoformat()
    }


# =============================================================================
# Network Functions
# =============================================================================

def send_with_retries(url: str, payload: dict, headers: dict, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """
    Send HTTP POST request with exponential backoff retry logic.
    
    Args:
        url: Target URL
        payload: JSON payload to send
        headers: HTTP headers
        timeout: Request timeout in seconds
    
    Returns:
        Dictionary with 'ok' (bool), 'status_code', and 'text' or 'error'
    """
    backoff = 1
    
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = requests.post(url, json=payload, headers=headers, timeout=timeout)
            return {"ok": True, "status_code": response.status_code, "text": response.text}
        
        except requests.RequestException as e:
            print(f"⚠️  POST attempt {attempt} failed: {e}", file=sys.stderr)
            time.sleep(backoff)
            backoff *= RETRY_BACKOFF
    
    return {"ok": False, "error": "All retry attempts failed"}


def submit_to_server(server_url: str, payload: dict, auth_token: str = None) -> dict:
    """
    Submit check results to the backend API.
    
    Args:
        server_url: Full URL of the submit endpoint
        payload: Check results payload
        auth_token: Optional Bearer token for authentication
    
    Returns:
        Response from send_with_retries
    """
    if not server_url:
        return {"skipped": True, "reason": "SERVER_URL not provided"}
    
    headers = {"Content-Type": "application/json"}
    
    if auth_token:
        # Handle both "Bearer token" and plain "token" formats
        if not auth_token.lower().startswith("bearer"):
            auth_token = f"Bearer {auth_token}"
        headers["Authorization"] = auth_token
    
    return send_with_retries(server_url, payload, headers)


# =============================================================================
# Entry Point
# =============================================================================

def main(argv=None):
    """
    Main entry point for the system check executable.
    
    Parses command-line arguments, runs all security checks,
    and submits results to the backend API.
    """
    # Parse command-line arguments
    parser = argparse.ArgumentParser(
        description="System security check for interview environment validation"
    )
    parser.add_argument(
        "--interview-id", required=True, type=str,
        help="Unique interview session identifier"
    )
    parser.add_argument(
        "--server", required=True, type=str,
        help="Backend API URL for submitting results"
    )
    parser.add_argument(
        "--agent", type=str,
        help="Optional custom agent identifier"
    )
    parser.add_argument(
        "--token", type=str,
        help="Optional Bearer token for API authentication"
    )
    
    args = parser.parse_args(argv) if argv else parser.parse_args()

    # Display status
    print(f"🔹 Interview ID: {args.interview_id}")
    print("🔹 Running system check...")

    # Run all security checks
    result = run_system_check()
    
    # Create metadata
    metadata = create_metadata(agent_id=args.agent, interview_id=args.interview_id)
    
    # Build payload
    payload = {
        "session_id": metadata["run_id"],
        "metadata": metadata,
        "result": result
    }

    # Submit to server
    print(f"📡 Sending payload to {args.server} ...")
    response = submit_to_server(args.server, payload, auth_token=args.token)

    # Display result
    if response.get("ok"):
        print(f"✅ Server response: {response.get('status_code')}")
    else:
        print(f"❌ Failed to send: {response}")

    # Print summary
    print(json.dumps({
        "interview_id": args.interview_id,
        "status": result.get("status"),
        "timestamp": result.get("timestamp")
    }, indent=2))


if __name__ == "__main__":
    main()
