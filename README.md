# Success Meet — Local Demo

A clean Flask web application for the Success Meet admission consultancy workflow:
- Super Admin dashboard
- Agent applications and admin approval
- Unique agent IDs
- Agent-specific student records
- Admission status tracking and history
- PDF agent ID cards
- Search and filters
- Audit log records

## Important architecture note

This ZIP is a **working local demo** using SQLite so you can run and evaluate the complete UI immediately. It does **not yet use Google Sheets as its live database**. This is intentional: credentials, spreadsheet access, and deployment configuration need to be set up safely before connecting real records. The app structure can be extended with a Google Sheets repository adapter after the workflow is approved.

Do not enter real Aadhaar numbers, identity documents, or real student information into the demo.

## Requirements
- Python 3.10+
- Windows, macOS, or Linux
- Internet connection for the first dependency installation

## Run on Windows
1. Extract the ZIP.
2. Open the extracted `success_meet_project` folder.
3. Double-click `run_windows.bat`.
4. Wait for dependencies to install and Flask to start.
5. Open http://127.0.0.1:5000 in your browser.

The script creates `.venv`, installs packages, and creates `.env` if missing.

## Run on macOS / Linux
```bash
chmod +x run_mac_linux.sh
./run_mac_linux.sh
```
Then open http://127.0.0.1:5000.

## Demo admin login
- Username: `admin`
- Password: `ChangeMe123!`

Change these values in `.env` before using this beyond local demonstration. The seeded admin is created only when no admin exists in the database.

## Test the workflow
1. Sign in as the Super Admin.
2. Open **Agent Applications** to review applications.
3. Sign out and click **Become an Agent**.
4. Submit a sample agent application with a username and a password of at least 10 characters.
5. Sign back in as admin, approve the pending application.
6. Sign out and log in using the applicant's chosen username/password.
7. Add students in the agent dashboard.
8. Sign in as admin and open a student to update admission status.
9. Return to the agent account to verify that the status is visible but not editable.
10. Download the agent's PDF ID card.

## Current demo limitations
- The application form includes email and account details but does not send a real email OTP. Email delivery and verified activation links must be configured for production.
- The local database is SQLite. Google Sheets integration is not active in this ZIP.
- The ID card PDF is text-based and does not include a verified agent photo or QR code.
- No Aadhaar upload is implemented intentionally.
- The app includes basic authorization and password hashing, but requires production hardening before public deployment (CSRF protection, rate limiting, secure activation/reset links, security review, secrets management, HTTPS, and robust audit/backup strategy).
- Do not deploy this demo publicly with the default credentials or debug mode enabled.

## Deployment outline
- Frontend and Flask can be deployed together on a Python web-service host for the first trial.
- For Vercel/Netlify frontend hosting, deploy Flask separately as a Python web service and configure the frontend API base URL.
- For a production backend, use PostgreSQL for transactional writes and Google Cloud Storage or equivalent restricted document storage if document uploads are necessary.
- To use Google Sheets, create a private spreadsheet and a Google Cloud service account with access only to that spreadsheet. Keep the service-account JSON outside source control and add a repository adapter. Do not expose Sheets credentials to the browser.

## Project structure
```text
success_meet_project/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── run_windows.bat
├── run_mac_linux.sh
├── README.md
├── templates/
└── static/
```
