# Chatroom

A small end-to-end encrypted chat for family. One HTML page, plus a tiny relay on Cloudflare.

**Live:** https://raymalonemac.github.io/chatroom/

## How the encryption works

- **Device key:** each phone or computer makes its own RSA-OAEP 2048-bit key pair in the browser (Web Crypto). The private key is created non-extractable and kept in IndexedDB. Nothing can read it out, not even the page itself.
- **Room key:** each room has one random AES-256-GCM key. Every message is encrypted with it, using a fresh 12-byte IV and the room ID as associated data.
- **Getting in:** a newcomer opens the invite link and sends a join request that carries their public key. A member compares the newcomer's 16-digit code (a SHA-256 fingerprint of that public key) by phone or in person, then taps **Let in**. That wraps the room key with the newcomer's RSA public key.
- **Files, photos and videos** are encrypted on the device with the room key (fresh IV, room ID + file ID as associated data), then uploaded to the relay. Up to 50 MB per file. The relay deletes each file 3 days after upload, and no copy is kept on the devices, so after 3 days the chat shows an “expired” card. Each room also has a 1 GB ceiling; past that, the oldest files go first.
- **The relay** only ever sees ciphertext, public keys and the display name in join requests. It keeps the last 1000 events per room so people who were offline can catch up.

Photos show inline (tap for full screen). Videos and audio play after a tap. Other files show a card with an Open button. Links are clickable. Direct image or video links and YouTube links show a preview, which loads from that site, so that site can see the viewer's IP address.

Enter sends, Shift+Enter adds a new line. You can also paste or drag files into a room.

The invite link also holds a random token. The relay refuses connections without it, which keeps strangers and spam out. The token protects access only. Even someone holding a stolen link can't read anything until a member lets them in.

## Clearing a room

Any member can tap the lock button, then **Clear room**. It deletes every message, photo and file in the room from the relay, for everyone, and leaves a line saying who cleared it. Only devices that were let in see the button.

The relay can't read the room key, so it checks a secret derived from it instead: the first member to connect registers a hash of that secret, and clearing must present the secret itself. Someone who has only the invite link can't clear the room.

## Limits (on purpose, for now)

- Removing someone doesn't change the room key. To shut someone out, make a new room.
- Messages aren't signed, so a member could post under another name.
- If a phone is wiped or its browser data is cleared, that device makes a new key and has to be let in again.
- On iPhone, add the page to the Home Screen. Otherwise Safari can erase site data after 7 days without a visit.

## Deploy the relay (once)

You need Node and a free Cloudflare account. Durable Objects with SQLite storage are included in the free plan.

```sh
cd worker
npx wrangler login
npx wrangler deploy
```

It prints `https://chatroom-relay.<your-subdomain>.workers.dev`. If that differs from `RELAY` at the top of the script in `index.html`, update `RELAY` (use `wss://…/ws`) and push.

Check it: opening `https://chatroom-relay.<your-subdomain>.workers.dev/` should show `chatroom relay ok`.

## Local testing

```sh
python3 -m http.server 8000          # in the repo root
cd worker && npx wrangler dev        # relay on :8787
```

Then open `http://localhost:8000/?relay=ws://localhost:8787/ws`. The `relay` parameter only works on localhost.
