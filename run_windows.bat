@echo off
setlocal
if not exist .venv (
  py -m venv .venv
)
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if not exist .env copy .env.example .env
echo.
echo Starting Success Meet...
echo Demo admin: admin / ChangeMe123!
echo Change the demo password before any real use.
python app.py
pause
