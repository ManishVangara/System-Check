#!/bin/bash
# ============================================
# System Check Launcher Script (macOS/Linux)
# Sample Interview ID: sample_candidate_001
# ============================================

SERVER_URL="http://localhost:8000"
BINARY_NAME="system_check"

# Check if binary exists in current directory
if [ ! -f "$BINARY_NAME" ]; then
    echo "Error: $BINARY_NAME not found in current directory."
    echo "Please download the executable first from: $SERVER_URL/download/binary/macos"
    exit 1
fi

# Make executable and run
chmod +x "$BINARY_NAME"
./"$BINARY_NAME" --interview-id "sample_candidate_001" --server "$SERVER_URL/submit"
