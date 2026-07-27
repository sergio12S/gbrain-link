# GBRAIN Link

GBRAIN Link is a small cross-platform Rust bridge that lets an MCP client on
one computer use a private GBRAIN instance on another computer without
exposing GBRAIN itself to the LAN.

The primary use case is a Mac running GBRAIN at `127.0.0.1:3030` and an Ubuntu
laptop running Codex, Claude Code, Gemini CLI, or another HTTP MCP client.

```text
Ubuntu agent -> http://127.0.0.1:3032/mcp
             -> encrypted Noise link over LAN
             -> Mac http://127.0.0.1:3030/mcp
```

## Status

This is an early security-conscious MVP. It is suitable for testing on a
trusted home LAN, but it has not received an independent security audit. For
internet or hostile-network access, use an SSH tunnel or Tailscale until this
project has been audited.

## Security model

- The GBRAIN server remains bound to loopback on the Mac.
- The wire protocol uses `Noise_XX_25519_ChaChaPoly_BLAKE2s`.
- Both devices show a six-digit short authentication string on first pairing.
- A device is trusted only when the code is confirmed on both computers.
- Static X25519 identities persist with mode `0600` on Unix.
- Every later connection authenticates both stored device identities.
- The host gateway allowlists only `/mcp`, `/ready`, `/health`, and
  `/capabilities`.
- The default `agent-safe` policy hides and rejects vault, remote command
  execution, destructive maintenance, and server-administration tools.
- The Ubuntu HTTP listener binds to `127.0.0.1` by default.
- HTTP redirects from the private upstream are not followed.
- Messages and concurrent connections have bounded limits.

mDNS announces only protocol version and a truncated device fingerprint. It
does not announce usernames, project names, memory counts, or memory content.

## Build

Rust 1.85 or newer is required.

```bash
git clone https://github.com/sergio12S/gbrain-link.git
cd gbrain-link
cargo build --release
```

The binary is `target/release/gbrain-link`.

## Run on the Mac

Start GBRAIN first and verify that it is ready:

```bash
curl http://127.0.0.1:3030/ready
```

Then share it for five minutes of first-device pairing:

```bash
gbrain-link host
```

Defaults:

- Link listener: `0.0.0.0:43173`
- Private upstream: `http://127.0.0.1:3030`
- Pairing window: 300 seconds
- Discovery service: `_gbrain-link._tcp.local.`
- Remote capability policy: `agent-safe`

macOS may ask whether the program may accept incoming network connections.
Allow it only on your private network.

## Run on Ubuntu

On the same LAN:

```bash
gbrain-link discover
gbrain-link connect
```

If multicast discovery is blocked by the router, use the Mac's LAN address:

```bash
gbrain-link connect --target 192.168.1.102:43173
```

Compare the six-digit code shown on both computers and confirm it on both.
After pairing, the Ubuntu terminal prints:

```text
Local MCP: http://127.0.0.1:3032/mcp
```

Configure the terminal agent to use that URL. Test it directly with:

```bash
curl http://127.0.0.1:3032/ready
curl http://127.0.0.1:3032/mcp
```

## Trusted devices

On the Mac, list or revoke Ubuntu clients:

```bash
gbrain-link devices clients
gbrain-link revoke clients <fingerprint-prefix>
```

On Ubuntu, list or forget trusted GBRAIN hosts:

```bash
gbrain-link devices servers
gbrain-link revoke servers <fingerprint-prefix>
```

Restart the Mac host with a short pairing window to add another device:

```bash
gbrain-link host --pairing-window 60
```

The default policy supports recall, learning, code context, signals, and task
lifecycle, but blocks secrets and command execution. A fully trusted client can
be granted the entire MCP surface explicitly:

```bash
gbrain-link host --access full
```

Full access includes vault and execution-capable tools. Do not enable it for a
device you would not trust with the Mac itself.

## CLI reference

```bash
gbrain-link --help
gbrain-link host --help
gbrain-link connect --help
```

For isolated development tests, state can be redirected:

```bash
gbrain-link --state-dir /tmp/gbrain-link-test host --no-discovery
```

## Network limitations

Automatic discovery works on a local multicast-capable network. Guest Wi-Fi
often isolates clients or blocks multicast; use `--target` in that case. This
MVP intentionally does not include a cloud rendezvous or relay service.

## Development

```bash
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Contributions and security reviews are welcome. Please do not publish an
unpatched vulnerability before maintainers have had a reasonable opportunity
to fix it.

## License

MIT
