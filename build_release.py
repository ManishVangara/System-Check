#!/usr/bin/env python3
"""
Build Release Script
====================
Compiles system_check_exe.py into a standalone executable using PyInstaller.

This script automates the build process for creating platform-specific binaries:
    - Windows: system_check.exe
    - macOS:   system_check
    - Linux:   system_check

The compiled binary is placed in the executables/{os_type}/ directory,
and all build artifacts are cleaned up automatically.

Usage:
    python build_release.py

Note: Must be run on each target OS to produce that platform's binary.
      PyInstaller cannot cross-compile.
"""

import subprocess
import platform
import os
import shutil
import sys


# =============================================================================
# Helper Functions
# =============================================================================

def run_command(cmd: str) -> None:
    """
    Execute a shell command and exit on failure.
    
    Args:
        cmd: Shell command to execute
    
    Raises:
        SystemExit: If command fails
    """
    print(f"🔨 Running: {cmd}")
    try:
        subprocess.check_call(cmd, shell=True)
    except subprocess.CalledProcessError as e:
        print(f"❌ Error during build: {e}")
        sys.exit(1)


def get_os_type() -> str:
    """
    Get the current operating system type.
    
    Returns:
        'windows', 'macos', or 'linux'
    """
    os_type = platform.system().lower()
    
    # Normalize Darwin to macos for consistency
    if os_type == "darwin":
        os_type = "macos"
    
    return os_type


def ensure_pyinstaller() -> None:
    """
    Ensure PyInstaller is installed, installing it if necessary.
    """
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("📦 Installing PyInstaller...")
        run_command(f"{sys.executable} -m pip install pyinstaller")


def clean_build_artifacts() -> None:
    """
    Remove PyInstaller build artifacts to keep the project clean.
    
    Removes:
        - build/ directory
        - dist/ directory
        - system_check.spec file
    """
    print("🧹 Cleaning up build artifacts...")
    
    if os.path.exists("build"):
        shutil.rmtree("build")
    
    if os.path.exists("dist"):
        shutil.rmtree("dist")
    
    if os.path.exists("system_check.spec"):
        os.remove("system_check.spec")
    
    print("✅ Cleanup complete!")


# =============================================================================
# Main Build Function
# =============================================================================

def build() -> None:
    """
    Build the system_check executable for the current platform.
    
    Steps:
        1. Detect current OS
        2. Ensure PyInstaller is available
        3. Clean any previous build artifacts
        4. Run PyInstaller to create single-file executable
        5. Move executable to executables/{os_type}/ directory
        6. Clean up build artifacts
    """
    os_type = get_os_type()
    print(f"🚀 Starting build for {os_type}...")

    # Step 1: Ensure PyInstaller is installed
    ensure_pyinstaller()

    # Step 2: Clean previous builds (in case of partial builds)
    if os.path.exists("build"):
        shutil.rmtree("build")
    if os.path.exists("dist"):
        shutil.rmtree("dist")

    # Step 3: Build the executable
    # --onefile: Create a single bundled executable
    # --clean:   Clean PyInstaller cache before building
    # --name:    Output filename (without extension)
    build_cmd = f'"{sys.executable}" -m PyInstaller --onefile --clean --name system_check system_check_exe.py'
    run_command(build_cmd)

    # Step 4: Determine binary name (Windows has .exe extension)
    binary_name = "system_check.exe" if os_type == "windows" else "system_check"

    # Step 5: Move to target directory
    target_dir = os.path.join("executables", os_type)
    os.makedirs(target_dir, exist_ok=True)

    src_path = os.path.join("dist", binary_name)
    dst_path = os.path.join(target_dir, binary_name)

    if os.path.exists(src_path):
        shutil.move(src_path, dst_path)
        print(f"✅ Build successful! Binary moved to: {dst_path}")
        
        # Step 6: Clean up build artifacts
        clean_build_artifacts()
    else:
        print("❌ Build failed. Output binary not found in dist/ directory.")
        sys.exit(1)


# =============================================================================
# Entry Point
# =============================================================================

if __name__ == "__main__":
    build()
