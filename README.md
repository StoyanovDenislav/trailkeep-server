# Trailkeep™

> **Trailkeep is built on [OwnTracks](https://owntracks.org).**
> The Android app, the iOS app and the location protocol are the work of the OwnTracks project and everyone who has contributed to it. Trailkeep is a personal fork that adds features I wanted, works on battery use, and replaces the recorder with a server that encrypts what it stores. Thank you to the OwnTracks team for building and maintaining such excellent free software.
>
> Trailkeep is not affiliated with or endorsed by OwnTracks. Bugs in Trailkeep belong here, not upstream.

Trailkeep is a self-hosted way for family and friends to see where each other are, in the style of Life360, without Google services and without handing your location to a company. It has three parts:

| Part | Repository | Based on |
|---|---|---|
| Server (this repository) | `trailkeep-server` | New, written in Go. Speaks the OwnTracks HTTP protocol. |
| Android app | `trailkeep-android` | [owntracks/android](https://github.com/owntracks/android), `oss` flavour (no Google Play Services) |
| Web app | `trailkeep-frontend` | [owntracks/frontend](https://github.com/owntracks/frontend), largely rewritten |

There is no iOS app and none is being worked on, because there is no funding for Apple's paid developer account. See [iPhone (iOS)](#iphone-ios) below.

## Screenshots

All people, places and trails below are fictional demo data.

![The map with the People panel: who is driving, walking, cycling or at home](docs/screenshots/web-map.jpg)

| | |
|---|---|
| ![A person's trail for today, with a stop](docs/screenshots/web-person-trail.jpg) | ![A heatmap of 30 days of history](docs/screenshots/web-heatmap.jpg) |
| A person's day: their trail and stops | 30 days as a heatmap |
| ![The group switcher](docs/screenshots/web-groups.jpg) | ![Dark mode](docs/screenshots/web-map-dark.jpg) |
| Switching groups | Dark mode |
| ![The first-visit tour](docs/screenshots/web-tour.jpg) | ![The admin panel](docs/screenshots/web-admin.png) |
| The first-visit tour | The admin panel: people, groups, passwords |
| ![The web app in Bulgarian](docs/screenshots/web-lang-bg.jpg) | ![The web app in Japanese](docs/screenshots/web-lang-ja.jpg) |
| In Bulgarian | In Japanese: one of 39 languages |

<p>
  <img src="docs/screenshots/web-mobile.jpg" alt="The web app on a phone, showing the Climbing group" width="300">
  <img src="docs/screenshots/web-signin.png" alt="Sign-in page" width="480">
</p>

## What Trailkeep adds on top of OwnTracks

### Seeing your people
- **A Life360-style map.** Each person appears as a marker with their initials. A People list shows what each person is doing in plain words, such as "Driving at 54 km/h", "Walking" or "At Home".
- **Bubbles at the screen edge** point to people outside the current view. A globe button zooms out to show everyone.
- **Smooth camera moves** when you select a person and when you go back to everyone.
- **A dimmed dark-mode map.** In dark mode the map is darkened instead of colour-inverted, so it stays readable.
- **One design on phone and web**: the same colours, type (Barlow) and wording.
- **First-run tours** on Android and the web, which you can replay from the menu.

### Languages
- **39 languages on phone and web**, English included:
  - all 24 official EU languages;
  - Norwegian, Icelandic, Ukrainian, Russian, Serbian, Macedonian, Albanian, Bosnian, Turkish, Catalan, Galician and Basque;
  - Chinese (Simplified), Japanese and Korean.
- **Choosing a language:** the phone app follows Android's per-app language setting. The web app follows your browser, or a choice in the account menu.
- **Help with translations is welcome.** They were made carefully but haven't been reviewed by native speakers yet, so some wording may sound off. If you speak one of these languages and spot something, please open an issue or a pull request.
  - Phone app texts: `values-<language>/` in the Android repo.
  - Web app texts: `src/locales/<language>.json` in the frontend repo, with a short style guide in `src/locales/README.md`.

### Groups and invites
- **Groups.** One person can be in several groups, such as Family and Climbing. A switcher at the top of the map picks which group is shown. You can create and leave groups from the phone or the web.
- **Invites by QR code or link.** Each invite works once and expires.
- **A QR scanner in the app**, for phones whose camera app doesn't pass codes on to other apps (GrapheneOS, for example).
  - Scanning an invite while signed in adds you to that group straight away.
  - Scanning a phone setup code fills in the whole connection for you.

### Movement and battery
- **Activity detection.** The app tells walking, running, cycling and driving apart. It uses the step sensor and GPS speed, with no Google activity recognition. Anything faster than a person can move counts as a vehicle.
- **Simpler tracking modes**:
  - **Auto**: off while you're still. The step sensor or the significant-motion sensor wakes it when you move. It tracks closely while you're moving and takes one precise fix every hour as a heartbeat.
  - **Manual**: you decide when to send.
  - **Battery saver**: periodic updates.
  - **Paused**: nothing is sent.
- **"Send location now"** sits in the menu. It's only on the toolbar in Manual mode, because the other modes send on their own.

### Safety

> **Safety warning.** SOS, crash detection and fall detection have not been thoroughly tested and should not be relied on in an emergency. Exercise caution always and call your emergency services if you can.

- **SOS**, for any reason:
  - **Starting it**: the big SOS button on the map, a Quick Settings tile, or a long-press on the app icon.
  - **The countdown**: you get 10 seconds to cancel. Cancelling is a slide, so a panicked tap can't undo it. "Send now" skips the wait.
  - **Discreet start**: the tile and the app icon open a dark, plain countdown that doesn't catch the eye.
  - **Silent by default**: your phone makes no sound, so it is safe to use if someone dangerous is near. Your groups get a loud alert that plays even when their phone is on silent.
  - **Sound alarm** is there for when you want attention, such as when you're lost. It's a generated siren played at full volume, in the 1–3 kHz range where hearing is most sensitive, and the torch flashes SOS in Morse code.
  - **While an SOS is on**: your location is shared every 10 seconds, even in Paused mode. The SOS survives a restart and continues until you tap "I'm safe".
- **Fall detection at home**: also while walking, standing or sitting, with the app closed and the screen off. It is on by default and can be switched off in the menu.
  - A phone that is tossed or dropped falls freely just before it lands, so those impacts are ignored.
  - A wake-up tilt sensor brings the phone out of sleep when it turns over, so this costs little battery.
- **Crash and fall detection** while driving, cycling or running:
  - After a hard impact followed by stillness, an "Are you OK?" screen and alarm appear over the lock screen.
  - If nobody answers within 10 seconds, an SOS is sent, and the phone beeps every 15 seconds so people nearby can find you.
  - A fall also requires the phone to have turned over, so a runner stopping at a light doesn't set it off.
- **Alerts when a friend sends an SOS or is safe again**, through your own self-hosted [ntfy](https://ntfy.sh) server, and in the app's own notification channel.

### History
- **A person's trail** for a day, 7 days or 30 days, with their stops marked.
- **A heatmap** of where they spend time, and every recorded point with its time. These are the views the OwnTracks recorder's web pages had.

### Running the server
- **One small Go program** stores and serves everything. It replaces the OwnTracks recorder and serves the web app.
- **Command-line tools** add people and groups, set passwords and reset two-step sign-in.

## Security and privacy improvements

| Area | OwnTracks recorder | Trailkeep server |
|---|---|---|
| Stored locations | Plain files on disk | Each record is encrypted (AES-256-GCM) and tied to its owner, so records can't be swapped between people. That covers position, speed, battery, places and the exact time. The key lives in a separate file. |
| Names and alerts | – | Display names, group names and each person's alert topic are encrypted too. Group names are looked up by a keyed hash, so the database can match them without holding them. |
| Who sees whom | Anyone who can read the recorder's data | Only people who share a group. The server enforces this for live updates, history and the friend list it sends to phones. |
| Web sign-in | Left to whatever you put in front of it | Password plus two-step sign-in with an authenticator app. Each code works once. |
| Phone sign-in | The same password as everything else | Each phone gets its own random password, created from the web app and handed to the phone in a QR code. It can be revoked per phone. Your real password never goes on a phone. |
| Passwords | – | Hashed with bcrypt. Signing in with a username that doesn't exist takes as long as a wrong password, so it doesn't reveal which usernames exist. |
| Admin | – | Admin accounts are separate. They manage people and groups, are never tracked, and can't see the map. A password an admin sets must be replaced by its owner at their first web sign-in. |
| Sessions | – | Random tokens stored only as hashes. Cookies are HttpOnly and SameSite=Lax, and Secure when you serve over HTTPS. HSTS is sent with HTTPS. |
| Invites | – | One-time codes, stored only as hashes, which expire. Single use is enforced in a database transaction. |
| Web access | – | Optional allow-list (`TRAILKEEP_WEB_ALLOW`): the web app, its sign-in and the admin panel answer only to your home network or VPN, while phones keep working from anywhere. |
| Input | – | Positions are checked on arrival (latitude, longitude, time), and request sizes are limited. |
| Outside services | – | No Google services. Push alerts go through your own ntfy server. The phone and the server make no other outside calls. |

### What a copied database still shows

Without the key file, a copy of the database shows only:
- usernames;
- which accounts share a group, without the group names;
- which **day** each location was recorded, without the time or the place;
- device names;
- SOS start times and reasons;
- phone labels;
- invite records.

Everything else is encrypted or hashed.

### Known gaps

These are listed so nobody relies on something that isn't there yet. Above all: SOS, crash detection and fall detection have not been thoroughly tested and should not be relied on in an emergency. Exercise caution always and call your emergency services if you can.

- Sign-in is limited to 10 wrong tries per address, or 20 per username, every 15 minutes. The counters live in memory and reset when the server restarts.
- Without `TRAILKEEP_DOMAIN`, the server runs plain HTTP, which is fine for trying it at home. For anything real, set a domain to get built-in Let's Encrypt HTTPS, or put it behind a reverse proxy.
- Map tiles still load from tile.openstreetmap.org, which sees your IP address and the area you view. A self-hosted tile server is not set up yet.
- OwnTracks payload encryption (the `encryptionKey` setting) is not supported. Encrypted messages are not stored.
- Only HTTP is supported. The Trailkeep server doesn't speak MQTT.
- Several phone features have not yet been tested on real hardware:
  - crash and fall detection with real impacts;
  - the SOS tile over the lock screen;
  - the SOS app-icon shortcut;
  - the QR scanner;
  - the tours.

## Hosting

Trailkeep is self-hosted software: you run your own server, and your locations stay on it. **We do not host any Trailkeep instances.** Anyone offering a Trailkeep server, sign-ups or an account for you is not us, and they can see what you send them. If we ever start hosting instances ourselves, we will announce it here first.

## Trademark

Trailkeep™ is the name of this project. The code is open, and you're welcome to use, change and share it under its licence. Please don't use the name Trailkeep or its logo for a modified version or a service you run, so people can tell it apart from this project. Give your fork its own name.

## License

Copyright (C) 2026 Denislav Stoyanov.

The server is free software under the **GNU Affero General Public License v3.0**, see [LICENSE](LICENSE). You may use, change and share it. If you run a changed version for other people, including as an online service, you must offer them its source code under the same licence.

The Android app stays under OwnTracks' EPL-1.0 and the web app under MIT.

## Disclaimer

Trailkeep is provided as is, without warranty of any kind. It is not medically or otherwise certified, and it is not a medical device or an emergency service: treat it as such. To the fullest extent the law allows, its author accepts no liability for any harm, loss or damage arising from using it or relying on it. SOS, crash detection and fall detection have not been thoroughly tested and should not be relied on in an emergency. Exercise caution always and call your emergency services if you can.

## Compatibility

- **The Trailkeep Android app with a stock OwnTracks recorder** works. The Trailkeep-only extras (groups, invites, QR join) hide themselves.
- **Stock OwnTracks apps with the Trailkeep server** work over HTTP. Use the phone's app password; `compat_test.go` checks this with real OwnTracks messages.

## iPhone (iOS)

There is no Trailkeep app for iPhone, and none is being worked on. Publishing on the App Store needs Apple's paid developer account (about €99 or $99 a year), and Trailkeep is a free project with no funding. If that changes, an iOS version can be looked at again.

Until then, there are two ways forward:
- **The official OwnTracks app for iOS** speaks the same protocol, so it can probably be used with a Trailkeep server: the person shows up on the map and sees the others in their groups. Trailkeep's own features (sending an SOS, fall and crash detection, groups in the app) aren't available that way. SOS alerts from others can arrive through the ntfy app. This hasn't been tested yet.
- **Contributing back to OwnTracks.** If the OwnTracks team is interested, I'm happy to offer everything Trailkeep adds to the OwnTracks project, so its features could reach their apps, including the one on iOS.

## Running your own server (Docker)

**Quickest way, including next to an existing web server:**
```sh
mkdir -p ~/trailkeep && cd ~/trailkeep
curl -fsSLO https://raw.githubusercontent.com/StoyanovDenislav/trailkeep-server/main/deploy/install.sh
bash install.sh
```

What the script does:
- It checks Docker and fetches `docker-compose.yml` and a `.env`.
- It **picks free ports** if 80 and 443 are already taken, for example by nginx, starting from 8080.
- It starts Trailkeep and prints the address and the one-time setup link.
- It only touches its own folder and its own Docker project (`trailkeep`), never your web server or other containers.
- Run it again to update.

Without a domain it serves plain HTTP on your network, which is good for trying it out. For use from outside, read on.


You need a computer that stays on, such as a home server, a Raspberry Pi or a small VPS, with Docker installed. For real use you also need a domain name.

1. **Point a domain at it.** Create a DNS record such as `track.example.org` pointing at your server's public IP. At home, forward ports **80** and **443** on your router to the server.
2. **Get the two files:**
   ```sh
   mkdir trailkeep && cd trailkeep
   curl -LO https://raw.githubusercontent.com/StoyanovDenislav/trailkeep-server/main/docker-compose.yml
   curl -L -o .env https://raw.githubusercontent.com/StoyanovDenislav/trailkeep-server/main/.env.example
   ```
3. **Edit `.env`:** set `TRAILKEEP_DOMAIN=track.example.org`. Trailkeep fetches and renews its own Let's Encrypt certificate.
4. **Start it:** `docker compose up -d`
5. **Create the admin account:** run `docker compose logs trailkeep`, open the one-time setup link it shows, and choose a username and password. You'll set up two-step sign-in the first time you sign in.
6. **Add people:** in the admin panel, add people or create groups, then send invites. Everyone sets up their own phone from the web app.

**Backups.** The database is copied every day to `/data/backups`, and the newest 14 are kept. The encryption key lives in its own volume (`keys`). Back up both, and **store the key somewhere other than the database backups**: without it the data can't be read, and with it anyone can read it.

**Updating.**
```sh
docker compose pull && docker compose up -d
```
Your data stays in the volumes. Trailkeep updates its database by itself on start.

**Already using a reverse proxy** (Caddy, nginx, Traefik)? Leave `TRAILKEEP_DOMAIN` empty and set `TRAILKEEP_BEHIND_PROXY=1` and `TRAILKEEP_PUBLIC_URL=https://…`. Then point the proxy at the container's port 80.

**Web app only from home or your VPN:** set `TRAILKEEP_WEB_ALLOW=192.168.0.0/24, 10.8.0.0/24` (your own networks). Everyone else gets "not available from this network" for the web app, the sign-in and the admin panel. Phones keep working from anywhere: they need to send locations and get SOS alerts on mobile data, and each of their requests is checked against the phone's own app password. Things to know:
- New people open their invite link from an allowed network (at your home, or on the VPN), because the invite page is part of the web app.
- Behind a proxy, set `TRAILKEEP_BEHIND_PROXY=1` so Trailkeep sees the visitor's address and not the proxy's.
- Opening your public address from home may arrive from your router's address or your public IP, depending on the router. If you're refused at home, look up which address your 403 came from in your proxy's access log (for nginx, `/var/log/nginx/access.log`) and add it.

**Without a domain**, for example to try it on your home network: leave `TRAILKEEP_DOMAIN` empty and open `http://<server-ip>`. It runs without HTTPS then, so don't expose it to the internet like that.

## Trying it locally

Requires Go 1.22 or newer.

```sh
./dev.sh          # starts the server on http://<your-ip>:8080 with test data
./dev-seed.sh     # in a second terminal: fake people with trails
```

Development accounts:
- `admin` / `admin` for the admin panel;
- `test` / `test` for a normal person.

Add `TK_SKIP_2FA=1` to skip two-step sign-in while developing, or `--https` to use a local certificate made with mkcert.

For a real install:

```sh
go build -o trailkeep .
./trailkeep user add yourname -admin -db trailkeep.db
./trailkeep serve -db trailkeep.db -key-file trailkeep.key -web ../frontend/dist -public-url https://your.domain
```

Back up `trailkeep.key` separately from the database. Without it the stored locations can't be read, and anyone holding both the key and the database can read them.
