# Nebula (public site)

Run it: `node server.js` (Node 18+, no npm install needed), then open http://localhost:3000

## Put it online
Any host that runs Node works: Render, Railway, Fly.io, or a VPS.
1. Upload this folder; start command `node server.js`.
2. Environment variables:
   - `SECURE=1`  once the site is on https (marks the login cookie Secure)
   - `ADMIN=yourusername`  sign up with that name first; it can type `/mute name`, `/unmute name`, `/clear` in chat
   - `DATA_FILE=/data/nebula.json`  point at a persistent disk or volume, or accounts vanish on redeploy
   - `PORT`  usually set by the host
3. Use https (Render/Railway/Fly give it for free; on a VPS put Caddy in front).

## Know the limits
- Games still run in the browser, so a tech-savvy player can edit their own balance. Fine for a toy; fixing it means moving bet results to the server.
- One server process and a JSON file: fine for hundreds of players, not tens of thousands.
- No password reset by email. Keep play-money only: no buying coins, no prizes.
