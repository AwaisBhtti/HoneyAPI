#!/usr/bin/env sh
# Run the test suite, then the offline evaluation. Exit non-zero on any failure.
set -e
cd "$(dirname "$0")/.."
if [ -z "$PYTHON" ]; then
    if [ -x venv/bin/python ]; then PYTHON=venv/bin/python
    elif [ -x venv/Scripts/python.exe ]; then PYTHON=venv/Scripts/python.exe
    else PYTHON=python
    fi
fi
"$PYTHON" -m pytest tests/ -q
"$PYTHON" tools/evaluate.py
