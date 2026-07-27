# Security policy

GBRAIN Link carries access to private agent memory. Treat vulnerabilities that
bypass pairing, device authentication, endpoint restrictions, or encryption
as high severity.

## Reporting

Please use GitHub private vulnerability reporting at
`https://github.com/sergio12S/gbrain-link/security/advisories/new`. Do not place
sensitive vulnerability details in a public issue.

## Supported versions

Only the latest release is supported during the pre-1.0 period.

## Operational guidance

- Keep GBRAIN itself on `127.0.0.1`.
- Keep the client proxy on `127.0.0.1`.
- Compare the pairing code on both physical devices.
- Do not use hidden automatic-pairing flags outside isolated tests.
- Revoke lost or retired devices immediately.
- Prefer SSH or Tailscale on public networks until an independent audit is
  complete.
