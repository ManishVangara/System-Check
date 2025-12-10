#!/usr/bin/env python3
"""
System Check API Server
=======================
A FastAPI-based backend that serves system check executables and launcher scripts,
receives security check results from candidates, and stores them in MongoDB.

Endpoints:
    - GET  /download/binary/{os_type}     - Download OS-specific executable
    - GET  /download/script/{os_type}     - Download launcher script with embedded interview ID
    - POST /submit                        - Receive and store system check results
    - GET  /check-status/{interview_id}   - Get status for an interview (path param)
    - GET  /check-by-interview            - Get status for an interview (query param)

Environment Variables:
    - MONGO_URI: MongoDB connection string (required for production)
    - PORT: Server port (default: 8000)
"""

from fastapi import FastAPI, HTTPException, Request, Query
from fastapi.responses import FileResponse, PlainTextResponse
from pathlib import Path
from pydantic import BaseModel
from typing import Any, Dict, Optional
from datetime import datetime, timezone
from pymongo import MongoClient
import os


# =============================================================================
# Configuration
# =============================================================================

# MongoDB connection - reads from environment variable, falls back to localhost
MONGO_URI = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017")

# Directory containing pre-compiled executables for each OS
BASE_DIR = Path(__file__).parent.resolve()
EXECUTABLES_DIR = BASE_DIR / "executables"

# MongoDB setup
client = MongoClient(MONGO_URI)
db = client["via_db"]
system_check_collection = db["system_check_logs"]


# =============================================================================
# FastAPI Application
# =============================================================================

app = FastAPI(
    title="System Security Check API",
    description="API for interview environment security validation",
    version="1.0.0"
)


@app.middleware("http")
async def log_requests(request: Request, call_next):
    """
    Middleware to log all incoming requests and responses.
    Useful for debugging and monitoring API usage.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    client_host = request.client.host if request.client else "unknown"
    
    print(f"[{timestamp}] Incoming: {request.method} {request.url.path} from {client_host}")
    
    try:
        response = await call_next(request)
        print(f"[{timestamp}] Responded: {response.status_code}")
        return response
    except Exception as e:
        print(f"[{timestamp}] Error: {e}")
        raise


# =============================================================================
# Request/Response Models
# =============================================================================

class SystemCheckPayload(BaseModel):
    """
    Payload received from the system_check executable.
    
    Attributes:
        session_id: Unique identifier for this check run
        metadata: Contains interview_id, machine_fingerprint, hostname, etc.
        result: Contains check results (status, VM detection, RDP, monitors, etc.)
    """
    session_id: str
    metadata: Dict[str, Any] = {}
    result: Dict[str, Any] = {}


class CheckStatusResponse(BaseModel):
    """Response model for status check endpoints."""
    found: bool
    status: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None
    message: Optional[str] = None


# =============================================================================
# Download Endpoints
# =============================================================================

@app.get("/download/binary/{os_type}")
def download_binary(os_type: str):
    """
    Serve the system_check executable for the specified operating system.
    
    Args:
        os_type: One of 'windows', 'macos', or 'linux'
    
    Returns:
        Binary file download (system_check.exe for Windows, system_check for others)
    """
    os_type = os_type.lower()
    
    # Validate OS type
    if os_type not in ["windows", "macos", "linux"]:
        raise HTTPException(400, "Invalid OS type. Use: windows, macos, linux")

    # Determine filename based on OS
    filename = "system_check.exe" if os_type == "windows" else "system_check"
    file_path = (EXECUTABLES_DIR / os_type / filename).resolve()

    # Check if binary exists
    if not file_path.exists():
        raise HTTPException(404, f"Binary not found for {os_type}")

    return FileResponse(
        str(file_path),
        media_type="application/octet-stream",
        filename=filename
    )


@app.get("/download/script/{os_type}")
def download_script(
    os_type: str,
    interview_id: str = Query(..., description="Unique interview identifier"),
    request: Request = None
):
    """
    Generate and serve a launcher script with the interview ID embedded.
    
    The script checks if the binary exists in the current directory,
    and if so, runs it with the correct parameters. This allows candidates
    to download both files separately and run the script.
    
    Args:
        os_type: One of 'windows', 'macos', or 'linux'
        interview_id: The unique identifier for this interview session
    
    Returns:
        .bat file for Windows, .sh file for macOS/Linux
    """
    os_type = os_type.lower()
    
    # Validate OS type
    if os_type not in ["windows", "macos", "linux"]:
        raise HTTPException(400, "Invalid OS type. Use: windows, macos, linux")

    # Sanitize interview_id to prevent injection attacks
    safe_id = interview_id.replace("\n", "").replace("\r", "")
    
    # Get the base URL from the incoming request (works for any deployment)
    base_url = str(request.base_url).rstrip("/")

    # Generate OS-specific launcher script
    if os_type == "windows":
        # Windows batch script
        content = f"""@echo off
REM ============================================
REM System Check Launcher Script
REM Interview ID: {safe_id}
REM ============================================

set SERVER_URL={base_url}
set BINARY_NAME=system_check.exe

REM Check if binary exists
if not exist "%BINARY_NAME%" (
    echo Error: %BINARY_NAME% not found in current directory.
    echo Please download the executable first from: %SERVER_URL%/download/binary/windows
    pause
    exit /b 1
)

REM Run the system check
"%BINARY_NAME%" --interview-id "{safe_id}" --server "%SERVER_URL%/submit"
pause
"""
        filename = f"run_{safe_id}.bat"
    else:
        # Unix shell script (macOS/Linux)
        content = f"""#!/bin/bash
# ============================================
# System Check Launcher Script
# Interview ID: {safe_id}
# ============================================

SERVER_URL="{base_url}"
BINARY_NAME="system_check"

# Check if binary exists
if [ ! -f "$BINARY_NAME" ]; then
    echo "Error: $BINARY_NAME not found in current directory."
    echo "Please download the executable first from: $SERVER_URL/download/binary/{os_type}"
    exit 1
fi

# Make executable and run
chmod +x "$BINARY_NAME"
./"$BINARY_NAME" --interview-id "{safe_id}" --server "$SERVER_URL/submit"
"""
        filename = f"run_{safe_id}.sh"

    return PlainTextResponse(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# =============================================================================
# Data Submission & Status Endpoints
# =============================================================================

@app.post("/submit")
def submit_system_check(payload: SystemCheckPayload):
    """
    Receive and store system check results from the executable.
    
    Uses upsert to either create a new record or update an existing one
    for the same interview_id. This handles cases where candidates
    run the check multiple times.
    
    Args:
        payload: Contains session_id, metadata (with interview_id), and check result
    
    Returns:
        Success message with interview_id
    """
    try:
        now = datetime.now(timezone.utc)

        # Extract interview_id from metadata
        interview_id = payload.metadata.get("interview_id")
        if not interview_id:
            raise HTTPException(400, "interview_id required in metadata")

        # Build document for MongoDB
        doc = {
            "session_id": payload.session_id,
            "metadata": payload.metadata,
            "result": payload.result,
            "server_received_at": now,
        }

        # Upsert: update if exists, insert if not
        key = {"metadata.interview_id": interview_id}
        system_check_collection.update_one(key, {"$set": doc}, upsert=True)

        return {
            "status": "success",
            "message": "System check stored",
            "interview_id": interview_id
        }

    except HTTPException:
        raise
    except Exception as e:
        print(f"[SUBMIT ERROR] {e}")
        raise HTTPException(500, f"Error: {e}")


@app.get("/check-status/{interview_id}", response_model=CheckStatusResponse)
def check_status(interview_id: str):
    """
    Get the system check status for an interview (path parameter version).
    
    Args:
        interview_id: The unique interview identifier
    
    Returns:
        Check status including PASS/FAIL, result details, and metadata
    """
    record = system_check_collection.find_one({"metadata.interview_id": interview_id})
    
    if record:
        return CheckStatusResponse(
            found=True,
            status=record.get("result", {}).get("status"),
            result=record.get("result"),
            metadata=record.get("metadata"),
        )
    
    return CheckStatusResponse(found=False, message="Not ready")


@app.get("/check-by-interview")
def check_by_interview(interview_id: str = Query(..., description="Interview ID to look up")):
    """
    Get the system check status for an interview (query parameter version).
    
    This is an alternative to /check-status/{interview_id} for clients
    that prefer query parameters.
    
    Args:
        interview_id: The unique interview identifier
    
    Returns:
        Check status including PASS/FAIL, result details, and metadata
    """
    record = system_check_collection.find_one({"metadata.interview_id": interview_id})
    
    if record:
        return {
            "found": True,
            "interview_id": interview_id,
            "status": record.get("result", {}).get("status"),
            "result": record.get("result"),
            "metadata": record.get("metadata"),
        }
    
    return {"found": False, "message": "No record"}


# =============================================================================
# Server Entry Point
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    
    port = int(os.getenv("PORT", "8000"))
    print(f"Starting System Check API on port {port}")
    
    uvicorn.run(app, host="0.0.0.0", port=port)
