#!/usr/bin/env bash
# PetroShield OT-AI - One-Click Demo Launcher (Linux / macOS)
# Starts FastAPI backend (port 8000), Streamlit SOC Dashboard (port 8501),
# and opens the interactive HTML5 Jury Presentation Deck in the default browser.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="${PROJECT_ROOT}/.venv"
PYTHON_BIN="${VENV_DIR}/bin/python"

echo "=========================================================="
echo "  PetroShield OT-AI - Launching Demo Environment (Linux)"
echo "=========================================================="

cd "${PROJECT_ROOT}"

# Create virtual environment automatically on first run if missing
if [ ! -x "${PYTHON_BIN}" ]; then
    echo "[0/3] Linux .venv not found - creating virtual environment and installing dependencies..."
    if command -v uv >/dev/null 2>&1; then
        uv venv "${VENV_DIR}"
        uv pip install --python "${PYTHON_BIN}" -r requirements.txt
    else
        python3 -m venv "${VENV_DIR}"
        "${PYTHON_BIN}" -m pip install --upgrade pip
        "${PYTHON_BIN}" -m pip install -r requirements.txt
    fi
fi

# Ensure clean shutdown of both background services on Ctrl+C / exit
BACKEND_PID=""
DASHBOARD_PID=""
cleanup() {
    echo ""
    echo "Shutting down PetroShield OT-AI services..."
    [ -n "${DASHBOARD_PID}" ] && kill "${DASHBOARD_PID}" 2>/dev/null || true
    [ -n "${BACKEND_PID}" ] && kill "${BACKEND_PID}" 2>/dev/null || true
    wait 2>/dev/null || true
    echo "Stopped cleanly."
}
trap cleanup INT TERM EXIT

echo "[1/3] Starting FastAPI Backend on http://127.0.0.1:8000 ..."
"${PYTHON_BIN}" -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 > /tmp/petroshield_backend.log 2>&1 &
BACKEND_PID=$!

sleep 3

echo "[2/3] Starting Streamlit SOC Dashboard on http://127.0.0.1:8501 ..."
"${PYTHON_BIN}" -m streamlit run dashboard/app.py --server.port 8501 --server.headless true > /tmp/petroshield_dashboard.log 2>&1 &
DASHBOARD_PID=$!

sleep 2

DECK_PATH="${PROJECT_ROOT}/presentation/presentation.html"
if [ -f "${DECK_PATH}" ]; then
    echo "[3/3] Opening Jury Presentation Deck and SOC Dashboard in browser..."
    if command -v xdg-open >/dev/null 2>&1; then
        xdg-open "http://127.0.0.1:8501" >/dev/null 2>&1 || true
        xdg-open "${DECK_PATH}" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then
        open "http://127.0.0.1:8501" >/dev/null 2>&1 || true
        open "${DECK_PATH}" >/dev/null 2>&1 || true
    fi
fi

echo ""
echo "All services launched!"
echo "  - SOC Dashboard : http://127.0.0.1:8501"
echo "  - FastAPI Docs  : http://127.0.0.1:8000/docs"
echo "  - Slide Deck    : ${DECK_PATH}"
echo "  - Logs          : /tmp/petroshield_backend.log & /tmp/petroshield_dashboard.log"
echo ""
echo "Press Ctrl+C to stop all services."

wait "${BACKEND_PID}" "${DASHBOARD_PID}"
