# TrustVault - Secure Personal Password Vault

TrustVault is a secure web app for students to store website passwords in one encrypted vault, instead of saving them in notes, screenshots or browser autofill.

Built as a single-person academic project - focusing on real security, not just UI.

## Live Demo
Live Link: https://trustvault-m0fa.onrender.com
GitHub Repo: https://github.com/mymunishashaik81-lgtm/trustvault

Note: First load on Render may take 30-50 seconds (free tier sleeps when idle).

## Why TrustVault?
- Notes app / Google Sheets lo passwords pedithe evaraina chudochu
- Browser lo save cheste shared laptop lo risk
- TrustVault lo prathi password user ki matrame kanipisthundhi - vere user ID marchina kuda 403 vastundi

## Tech Stack
- Frontend: HTML, CSS, JavaScript (no framework - to understand auth flow clearly)
- Backend: Node.js, Express.js
- Database: PostgreSQL (Neon) + pg pool
- Auth: JWT + bcrypt (cost 10)
- Hosting: Render

## Features
- Signup / Login with hashed passwords - plain passwords never stored
- Add / View / Search / Delete vault entries
- Owner-only access - IDOR protection on every route
- JWT expiry + protected routes - token lekunda vault open avvadu
- Input validation + sanitization - SQL injection & XSS basic protection
- Audit logs - evaru em chesaro record avthundi

## How To Run Locally
git clone https://github.com/mymunishashaik81-lgtm/trustvault.git
cd trustvault
npm install
Create .env file:
DATABASE_URL=your_neon_postgres_url
JWT_SECRET=your_secret
npm start
Open: http://localhost:3000

## Project Structure
server.js - Entry point, PORT, middleware
db.js - Postgres pool connection
schema.sql - Tables: users, documents, shares, audit_logs
routes/auth.js - Signup / Login
routes/vault.js - CRUD with owner check
middleware/auth.js - JWT verify
THREATS.md - Full threat model
PROMPTS.md - AI usage log

## Security Notes
- .env is never committed - check .gitignore
- Secrets are stored only in Render Environment Variables
- See THREATS.md for full attack scenarios, mitigations and known limitations

## Author
Project by mymunishashaik81-lgtm