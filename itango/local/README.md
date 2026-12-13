# Mac LAN test server (not production)

Use a trusted private en0 Wi-Fi subnet (/24 or smaller), with a DHCP reservation for this Mac. Do not forward TCP 8443 on the router. Clients on this subnet can register without email verification and upload files. Use synthetic data. Stop before joining untrusted networks; an identical subnet/address is not proof of the same network.

Requires sibling web (npm ci, Node 22+), tinode-js and gateway checkouts, Go, Python 3.9+, Homebrew Caddy, OrbStack with Docker CLI, the existing itango-pg container (unless-stopped) and the separate development chat LaunchAgent. Restrict the development DB by running `docker compose -f docker/docker-compose/itango.dev.yml up -d db` from chat with the original compose project/volume. Never remove volumes. Restart the dev agent after updating run-chat.sh. No public tunnels, global trust changes or privileged ports required.

From this directory, with L40S_API_KEY available to first install only:

- `./manage.sh install`: build server binaries, create itango_lan once, build Web and install login agents. The existing dev DB and gateway are separate. Do not move the repos. Requires Mac login and wakefulness. OrbStack opens at login; Docker restarts the shared DB unless manually stopped. launchd keeps proxy, mDNS, chat and gateway running.
- `./manage.sh status`, `start`, `restart`, `stop`: manage LAN agents. Stop removes their login entries; start recreates them. The shared OrbStack, DB and original dev services stay running.
- `./manage.sh deploy`: build Web and atomically switch current. `rollback` swaps current and previous Web directories only. Reopen the PWA to refresh. Keep old releases for rollback; remove unused releases manually.
- `./manage.sh check`: network, TLS, bundle, authentication and WSS checks. `probe`: synthetic registration, login, group message, authenticated model list and upload, then remove test group/account. No inference. An interrupted probe can leave a synthetic account. Uploads are subject to normal GC.
- `./manage.sh code`: print one private 10-credit LAN test voucher locally. Type `/redeem CODE` in the app. No daily free credits; actual AI prompts go to Ruaara and cost the owner money. Test credit ratios are not vendor prices.

Visit https://itango.local:8443 or the LAN IP with port 8443 (separate browser storage per origin). On the Mac export **only** the public root:

```sh
openssl x509 -in "$HOME/Library/Application Support/iTango-LAN/root.crt" -outform DER -out ~/Desktop/iTango-LAN.crt
openssl x509 -inform DER -in ~/Desktop/iTango-LAN.crt -noout -sha256 -fingerprint
```

AirDrop directly to your test iPhone. Install the downloaded profile in Settings → General → VPN & Device Management, then General → About → Certificate Trust Settings. Trusting a root affects the entire device; verify the fingerprint and remove the profile after testing. On Mac use Keychain Access with the login keychain for SSL trust. Safari → Share → Add to Home Screen. Allow local network and microphone access if requested. Verify from a second device; guest Wi-Fi client isolation may block access. Register new LAN accounts, not localhost accounts.

Keep `~/Library/Application Support/iTango-LAN` private (0700): Caddy CA private keys, chat encryption keys, private gateway.toml, uploads, releases and logs live there. Back up keys with the database; never regenerate them over existing data. Keep the Mac address reserved; network changes require updating the listener, launchd and allowed origins together. Check disk usage periodically. This is a test installation, not a public service.
