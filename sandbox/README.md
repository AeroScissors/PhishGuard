# Sandboxed link analysis (not shipped, off by default)

PhishGuard never opens or downloads the links it checks. Every verdict comes from
the URL text, the allow and block lists, and the threat feeds.

A sandbox that opens suspicious pages in a throwaway browser would add evidence
(final landing page, login forms, page title), but it is also a way for an
attacker to make the server send requests on their behalf. This release does not
include one, because its isolation could not be verified in the environment it
was built in. The setting exists so the console can show the state:

- `sandbox_enabled` is `false` by default.
- Turning it on through the console or `PUT /api/v1/settings` is refused with
  `409 sandbox_unavailable`.
- `GET /api/v1/system/info` reports `"sandbox": {"available": false, ...}`.

## What a sandbox must meet before it can be enabled

A future sandbox service should be accepted only when all of these are shown by
tests in the target environment, not assumed:

1. **Network isolation.** Its own container network with an egress proxy. No
   route to the database, cache, backend, Docker socket, cloud metadata
   (169.254.169.254, fd00:ec2::254) or any RFC 1918, loopback, link-local,
   CGNAT, multicast or reserved range.
2. **SSRF checks on every hop.** Resolve the host once, refuse non-public
   addresses, then connect to that pinned address (not a second lookup), and
   repeat the check for every redirect. Only `http` and `https`, ports 80 and
   443 only.
3. **DNS rebinding protection.** Because the address is pinned per connection,
   a record that changes between check and connect cannot reach an internal
   address. The egress proxy repeats the check as a second layer.
4. **Process isolation.** Non-root, read-only root filesystem, no capabilities,
   seccomp profile, memory, CPU and time limits, a fresh browser profile per
   job, no downloads, no persistence.
5. **No credentials.** Never submits forms, never types into pages, never sends
   cookies from anywhere else.

`threat_intelligence/phishguard_ti/providers.py` (`check_public_https`) already
applies the address checks to feed downloads and is the starting point for item 2.
