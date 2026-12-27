#!/usr/bin/env bash
set -e
if [ ! -d ".venv" ]; then python3 -m venv .venv; fi
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if [ ! -f ".env" ]; then cp .env.example .env; fi
echo "Demo admin: admin / ChangeMe123!"
echo "Change the demo password before any real use."
python app.py
