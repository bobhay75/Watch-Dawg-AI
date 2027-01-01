# Watch-Dawg on an older PC

This opt-in mode runs independently of GitHub while the PC is on. The existing monitor and required coverage workflow are unchanged. No cloud execution, model inference, external messages, automatic repairs or publication. This is a single-machine health check, with local read-only retries.

## Practical starting point

Use a supported 64-bit Linux distribution such as Ubuntu 24.04, Python 3.12 with SQLite, OpenSSL and CA certificates, a non-admin user, two CPU cores, 2 GB RAM and about 1 GB free on a healthy local disk beyond the OS. This is an estimate, not a measured hardware minimum. No GPU, model download, subscription, pip package or container is needed. A local model would require separate sizing and integration. Prefer Ethernet and reliable power. Disable sleep during monitoring only if appropriate. An existing UPS can help. Confirm the clock after a power loss. No program on this PC can report its own complete power loss without another observer.

A container is optional. It needs Python 3.12 and the same certificates, read-only code and a persistent private volume for SQLite. Loopback and gateway observations inside a container describe its network namespace. Prefer native execution here. Do not expose a container port or grant privileged networking.

## Start privately

Run from the repository root. Use a new directory outside the checkout and outside synced or shared storage.

    umask 077
    home="$HOME/.watch-dawg-local"
    mkdir -m 700 "$home" && printf '{}\n' > "$home/approved.json"
    python3 -B -m scripts.recovery_watch local --home "$home" --serve 8765

The empty configuration performs no network probes. Open http://127.0.0.1:8765/ on this PC. The summary at /status.json contains no target addresses. For an authorized LAN client with existing SSH access, use a local tunnel such as
`ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 user@LAN_HOST` and open that same numeric loopback URL. Use the same port at both ends. No router, DNS, credential or firewall changes are needed. Do not publish this port. Anyone on the host able to access loopback can see the summary. Stop with Ctrl+C. For automatic restart after boot, an administrator may separately approve a service manager using the same command, absolute paths, a private user, fixed working directory and restart on failure. No service has been installed.

For a single cycle omit --serve and its port. Add --status for inspection without probes. A one-shot exit of 2 means the local view is available but required coverage is held. Exit 1 indicates an error. Never chain a local exit to release a report.

## Approve only free read-only health targets

The configuration itself is the operator allowlist. Only use endpoints you control or have permission to check, including the configured resolver. Do not enter keys, personal information, paid URLs or action routes. Start a separate private directory for each configuration. Stop the old service before changing targets. Keep its previous history isolated.

Optional object members below use placeholders that deliberately cannot run. Remove unapproved members. Use genuinely distinct operators and routes for the two controls. Different network prefixes and hostnames filter obvious duplicates but do not prove independence.

    {
      "app": {"ip":"127.0.0.1","port":8080,"path":"/health"},
      "gateway": {"ip":"APPROVED_RFC1918_ADDRESS","port":443},
      "control_a": {"ip":"APPROVED_PUBLIC_IPV4_A","name":"FIRST_FQDN"},
      "control_b": {"ip":"APPROVED_PUBLIC_IPV4_B","name":"SECOND_FQDN"},
      "host": {"ip":"APPROVED_PUBLIC_IPV4_C","name":"APP_FQDN","path":"/health"},
      "source": {"ip":"APPROVED_PUBLIC_IPV4_D","name":"SOURCE_FQDN","path":"/status"}
    }

Use distinct public /16 prefixes, distinct final two DNS labels, lowercase FQDNs and paths of / or a single segment. The app uses local HTTP HEAD. The gateway checks TCP only, so choose a known listening port. Controls compare DNS with pinned public IPv4 and validate TLS on 443. Host and source also issue HTTPS HEAD. No credential forwarding or redirects. A changed pin, blocked HEAD, rate limit, expired certificate, captive portal or closed gateway port needs operator review. A responding endpoint does not establish that a data feed is current. HTTP 401/403 suggests authorization or policy, not a request to change permissions. A failed pair with a working gateway suggests a shared path problem. It cannot distinguish an ISP problem from filtering or prove a regional outage.

## Data and recovery

Optionally copy matching decision.json and results.json from an already trusted recovery_watch run into the private directory, mode 600, using atomic file replacements. A missing, mismatched, invalid or future pair cannot supply current evidence. The existing gate validates the projection at its original timestamp. The dashboard counts historical gaps by collector and marks data stale after 15 minutes. A digest checks integrity, never origin or truth.

The service checks for due work every 30 seconds. Each cycle takes at most six sequential worker calls with five-second deadlines. Healthy checks repeat after five minutes. Failed roles back off independently to one hour. One durable recheck per role survives restarts and requires two successful due checks in succession. A crash may repeat a read. No notification, write or model action is queued. Connectivity recovery cannot resolve missing monitor observations. Revalidate separately with the existing authorized monitor before relying on current coverage.

SQLite keeps 288 cycle receipts in local.sqlite3, with pending checks carried forward, a FULL synchronous rollback journal and a 2048-page database cap (typically 8 MiB, plus temporary storage). Keep the journal with the database. Stop on corruption, full disk or a clock rollback and investigate before restarting. Save a private copy while stopped. Never reset a damaged store to manufacture a successful result. Stop the service to roll back. The original monitor needs no data migration.

## Offline verification

    python3 -B -m unittest discover -s tests -p test_local_resilience.py -v

Tests inject synthetic observations in isolated processes and use loopback for HTTP. They do not verify an actual home network, device, ISP, provider, SSH tunnel or power supply.
