# PROMPTS.md - AI Assistance Log - TrustVault

This file documents how AI was used as a learning assistant. All final decisions, code review and testing were done by me.

## 1. Architecture Decision
Prompt: "I want to build TrustVault - a password vault for students. I have Node.js, Express, MongoDB, JWT. Don't give full code. First explain the folder structure and why we should separate routes, models, middleware - and what happens if we put everything in server.js"

What I changed: I rejected the single-file suggestion. I split into routes/auth.js, models/User.js, middleware/auth.js because single file becomes unmaintainable and one auth bug exposes all routes.

## 2. Threat Modeling
Prompt: "Act as a security reviewer. My app stores user passwords in MongoDB and uses JWT in localStorage. List 5 realistic attacks a college attacker could do, rank by impact, and tell me which 2 I must fix first for a production-ready submission"

What I changed: AI suggested HttpOnly cookies, but I kept localStorage for simplicity and documented it as a Known Limitation in THREATS.md instead of pretending it is fully secure.

## 3. Secure Password Storage
Prompt: "Explain bcrypt salt rounds vs plain hashing. If I use bcrypt with 10 rounds, what is the attacker cost? Show me a vulnerable code example and a fixed code example side by side, don't just explain theory"

What I learned: I understood why we never store plain passwords and why compare() is timing-safe.

## 4. Authorization Bug - IDOR
Prompt: "Here is my route: GET /api/vault/:id. I check JWT but I don't check ownerId. Write an attack scenario where User A reads User B's password using only Postman, then show the 3-line fix"

What I changed: Added check `if (item.ownerId.toString() !== req.user.id) return 403` on every vault route.

## 5. Git Author Fix
Prompt: "My commit shows my friend's name because I used her laptop. I already pushed. How do I rewrite author to my name without losing code? Explain difference between amend, rebase --root and filter-branch and when force push is safe"

What I did: Used `git rebase --root --exec "git commit --amend --reset-author --no-edit"` + `git push --force` because repo had only 1 collaborator (me) and no one else had pulled.

## 6. Deployment Debugging
Prompt: "My app works on localhost but crashes on Render with 'Cannot find module'. List the 4 most common reasons for Render crash - missing start script, PORT env, case-sensitive file names, .env not set - and how to check each in Render logs"

What I did: Fixed PORT to `process.env.PORT || 3000` and moved secrets to Render Environment Variables.

## Declaration
AI was used for explanation, threat brainstorming and debugging. I wrote, tested and verified the final code. No prompt was copied blindly.