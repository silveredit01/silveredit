# Monarch System online

## Try on your computer (Node 24)
`node server.js` then open http://localhost:3000

## Put it online
1. Rent a small Linux server (VPS) and install Docker.
2. Point your domain's DNS A record to the server's IP.
3. Open only ports 80 and 443 (plus SSH, with key login). Never expose 3000.
4. Copy this folder there. `cp .env.example .env`, set DOMAIN, set INVITE_CODE to the output of `openssl rand -hex 16`.
5. `docker compose up -d --build`. HTTPS is set up automatically.

## Backup (weekly, then copy the folder off the server)
`docker compose stop app && docker compose cp app:/data ./backup-$(date +%F) && docker compose start app`

## Not included
Password reset, account deletion screen, two-factor sign-in, monitoring.
Update the server and images monthly: `docker compose pull && docker compose build --pull && docker compose up -d`.

## Install on your phone
Open your https address, then use the browser menu and "Add to Home Screen".
