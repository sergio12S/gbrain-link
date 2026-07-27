# GBRAIN Link Protocol v1

This document describes the interoperable wire protocol implemented by
GBRAIN Link 0.1. The protocol is deliberately small: discovery is optional,
identity is end-to-end, and each authenticated connection carries one HTTP
request and one HTTP response.

## Goals

- Keep the GBRAIN HTTP server bound to loopback.
- Authenticate both devices without a certificate authority.
- Make first pairing verifiable by a person with access to both devices.
- Preserve ordinary stateless HTTP MCP semantics at the client boundary.
- Expose a narrow endpoint and tool surface by default.

Non-goals for v1 include internet rendezvous, relay service, database
replication, anonymous access, and transparent arbitrary TCP forwarding.

## Discovery

The host advertises DNS-SD service type:

```text
_gbrain-link._tcp.local.
```

TXT keys:

| Key | Meaning |
| --- | --- |
| `v` | Protocol major version (`1`) |
| `id` | First 16 lowercase hex characters of SHA-256(static public key) |

The instance name is a human-readable device name. No username, project,
memory count, or secret is advertised. Discovery is only a convenience; a
client may connect to an explicit `IP:port`.

## Cryptographic channel

Every TCP connection performs:

```text
Noise_XX_25519_ChaChaPoly_BLAKE2s
```

- X25519 static keys identify devices.
- Noise XX ephemeral keys provide forward secrecy.
- ChaCha20-Poly1305 authenticates and encrypts transport messages.
- BLAKE2s hashes the handshake transcript.

Static private keys are generated from the operating system CSPRNG and stored
in a user-only file (`0600` on Unix).

## Framing

Handshake and transport ciphertexts use a four-byte big-endian length followed
by that many bytes. A raw frame is limited to 65,535 bytes.

Application JSON may be up to 16 MiB. It is split into encrypted chunks. Each
plaintext chunk begins with:

```text
u32 sequence_index (big endian)
u32 total_chunks   (big endian)
bytes JSON fragment
```

Chunks must be ordered, share one total, and remain within configured limits.

## Pairing

After Noise XX, the client sends an encrypted `ClientHello` containing protocol
version and device name. The host checks the authenticated client static key.

For a new key while the pairing window is open:

1. Both peers derive `SHA-256(noise_handshake_hash)`.
2. The first four bytes, modulo 1,000,000, form a zero-padded six-digit short
   authentication string (SAS).
3. The host sends `PairingRequired` and both devices display their locally
   derived SAS.
4. A person compares the values and confirms on both devices.
5. Only two positive decisions add each static key to the opposite trust store.

A mismatched SAS aborts pairing. A closed pairing window rejects unknown keys.
Known static keys bypass pairing but still complete a fresh Noise XX handshake.

## Request exchange

After authentication the client sends one encrypted `ProxyRequest`:

```json
{
  "method": "POST",
  "path_and_query": "/mcp",
  "headers": [["content-type", "application/json"]],
  "body_b64": "..."
}
```

The host returns one encrypted `ProxyResponse`:

```json
{
  "status": 200,
  "headers": [["content-type", "application/json"]],
  "body_b64": "..."
}
```

The connection then closes. One connection per request keeps multiplexing and
recovery semantics simple for v1; concurrent local HTTP requests use separate
authenticated connections.

Allowed paths are exactly:

- `/mcp`
- `/ready`
- `/health`
- `/capabilities`

Allowed HTTP methods are `GET`, `HEAD`, and `POST`. Hop-by-hop headers are not
forwarded, and upstream redirects are disabled.

## Capability policy

`agent-safe` is the default host policy. It filters tool discovery and rejects
`tools/call` for sensitive categories, including:

- vault access;
- command-executing autopilot;
- team autorun workers;
- sandbox cloning;
- delegated external MCP invocation;
- destructive maintenance and server administration.

Recall, learning, code context, signals, and ordinary task lifecycle remain
available. `--access full` explicitly disables this filter for a fully trusted
client.

## Revocation

Trust stores are local JSON files containing device name, public key,
fingerprint, and pairing time. Removing a peer key makes its next connection an
unknown-device pairing attempt. Revocation takes effect on the next request
because v1 opens a fresh channel per HTTP exchange.

## Threat model and limitations

The SAS comparison protects first pairing against an active network
man-in-the-middle when the user actually compares both devices. Encryption
protects later traffic from LAN observers. The protocol does not protect a
compromised endpoint, a user who approves an unverified code, denial of service,
or secrets deliberately exposed through `--access full`.

DNS-SD reveals that a GBRAIN Link host exists and exposes a truncated public-key
fingerprint. Hosts should advertise only while sharing is intended. Independent
security review is recommended before relying on v1 across hostile networks.
