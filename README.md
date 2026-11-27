# Nebula (public site)

Run it: `node server.js` (Node 18+, no npm install needed), then open http://localhost:3000
Or build the included `Dockerfile` on any host that runs Docker.

## Put it online
1. Upload this folder to GitHub (keep `index.html` inside the `public` folder).
2. On your host (Render, Railway, Fly.io, a VPS...) deploy it with Docker or `node server.js`.
3. Environment variables:
   - `ADMIN`      **your username**, e.g. `ben`. Required for staff tools. Sign up with exactly that name and you become the Owner.
                  Several owners: `ADMIN=ben,sam`
   - `SECURE=1`   once the site is on https
   - `DATA_FILE=/data/nebula.json`  point at a persistent disk, or accounts vanish whenever the host restarts or redeploys
   - `PORT`       leave it out, the host sets it

## Staff roles and tags
Open the **Moderation** tab (only staff see it).

| Role | Who gets it | What they can do |
|---|---|---|
| Owner (root) | usernames in `ADMIN` | everything, including backups, deleting accounts, resetting progress, giving the Admin tag |
| Owner | has the Owner tag | the same, except they can't touch other owners |
| Admin | Admin tag | tags, custom tags, ban/unban, coins, rename, chat settings, word filter, game switches, coin rain, clear chat |
| Moderator | Moderator tag | warn, mute/unmute, log a player out, delete chat messages |

Cosmetic tags (Helper, Developer, VIP, Verified, Supporter, Legend, Booster, OG) plus a custom text tag with a colour can be given by Admins and above.
People can only moderate someone below their own role.

## If your host wipes files on redeploy
Without a persistent disk, every deploy erases all accounts. Before you deploy, open Moderation > Games & server > **Download backup**.
After the deploy, sign up with your `ADMIN` username, then use **Restore from file** to bring everyone back.
Players who were logged in are told their session expired and just log in again.

## Know the limits
- Games still run in the browser, so a tech-savvy player can edit their own balance. Fine for a toy; fixing it means moving bet results to the server.
- One server process and a JSON file: fine for hundreds of players, not tens of thousands.
- No password reset by email. Keep play-money only: no buying coins, no prizes.
