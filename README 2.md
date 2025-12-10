# System Check API

A client-server application for validating interview environments by detecting potentially unauthorized setups like virtual machines, remote access tools, and multiple monitors.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         Interviewer                             │
│                              │                                  │
│                    GET /check-status/{id}                       │
│                              ▼                                  │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │                    FastAPI Server                         │  │
│  │  • /download/binary/{os}    - Serve executables          │  │
│  │  • /download/script/{os}    - Generate launcher scripts  │  │
│  │  • /submit                  - Receive check results       │  │
│  │  • /check-status/{id}       - Query results               │  │
│  └──────────────────────────────────────────────────────────┘  │
│                              │                                  │
│                         MongoDB                                 │
└─────────────────────────────────────────────────────────────────┘
                               ▲
                               │ POST /submit
                               │
┌─────────────────────────────────────────────────────────────────┐
│                      Candidate Machine                          │
│  1. Download system_check binary                                │
│  2. Download run_{id}.bat/.sh script                            │
│  3. Run script → executes binary → sends results                │
└─────────────────────────────────────────────────────────────────┘
```

## Security Checks Performed

| Check | Description |
|-------|-------------|
| Virtual Machine | Detects VMware, VirtualBox, Hyper-V, Parallels, QEMU |
| Remote Desktop | Detects RDP sessions, Screen Sharing |
| Remote Tools | Detects TeamViewer, AnyDesk, VNC, RustDesk |
| Multiple Monitors | Checks for more than one display |
| Input Devices | Detects multiple keyboards/mice (KVM indicators) |

## Quick Start

### 1. Start the Server

```bash
# Set up environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Configure MongoDB connection
export MONGO_URI="mongodb://username:password@host:27017"

# Start server
python "final_system_check_api 4.py"
```

Server runs on `http://localhost:8000`

### 2. Candidate Flow

The candidate downloads two files:

```bash
# 1. Download executable
curl -o system_check http://your-server.com/download/binary/macos

# 2. Download launcher script (interview ID embedded)
curl -o run_interview.sh "http://your-server.com/download/script/macos?interview_id=candidate123"

# 3. Run the script
chmod +x run_interview.sh
./run_interview.sh
```

### 3. Check Results

```bash
curl http://your-server.com/check-status/candidate123
```

## Building Executables

Use `build_release.py` to compile platform-specific binaries:

```bash
# Activate virtual environment
source venv/bin/activate

# Build for current platform
python build_release.py
```

**Output:** `executables/{os}/system_check[.exe]`

> **Note:** Run on each target OS. PyInstaller cannot cross-compile.

## Project Structure

```
System_Check_Final/
├── final_system_check_api 4.py    # FastAPI server
├── system_check_exe.py            # Client executable source
├── build_release.py               # Build automation script
├── requirements.txt               # Python dependencies
├── executables/                   # Pre-built binaries
│   ├── windows/system_check.exe
│   ├── macos/system_check
│   └── linux/system_check
├── sample_run.bat                 # Example Windows launcher
└── sample_run.sh                  # Example macOS/Linux launcher
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/download/binary/{os}` | GET | Download executable (windows/macos/linux) |
| `/download/script/{os}?interview_id=X` | GET | Get launcher script with embedded ID |
| `/submit` | POST | Submit check results |
| `/check-status/{interview_id}` | GET | Get results (path param) |
| `/check-by-interview?interview_id=X` | GET | Get results (query param) |

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MONGO_URI` | Yes | `mongodb://127.0.0.1:27017` | MongoDB connection string |
| `PORT` | No | `8000` | Server port |

## CI/CD with GitHub Actions

Executables are automatically built for all platforms using GitHub Actions.

### Triggers

| Event | Result |
|-------|--------|
| Push to `main`/`master` | Builds all 3 executables |
| Pull request | Builds for validation |
| Tag `v*` (e.g., `v1.0.0`) | Builds + creates GitHub Release |
| Manual dispatch | On-demand build from Actions tab |

### Downloading Artifacts

1. Go to **Actions** tab in your GitHub repository
2. Click on a successful workflow run
3. Download artifacts: `executable-windows`, `executable-macos`, `executable-linux`

### Creating a Release

```bash
git tag v1.0.0
git push origin v1.0.0
```

This triggers the workflow and attaches all executables to the GitHub Release.

## Sample Scripts

### Windows (`sample_run.bat`)
```batch
@echo off
set SERVER_URL=http://localhost:8000
system_check.exe --interview-id "candidate123" --server "%SERVER_URL%/submit"
```

### macOS/Linux (`sample_run.sh`)
```bash
#!/bin/bash
SERVER_URL="http://localhost:8000"
./system_check --interview-id "candidate123" --server "$SERVER_URL/submit"
```


