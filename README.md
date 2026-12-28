# PQC-Khepra-MCP

**Post-quantum signing and a flight recorder for AI agents.**

[![License: KSCL-1.1 (source-available)](https://img.shields.io/badge/License-KSCL--1.1_(source--available)-blue)](LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.nouchix%2Fpqc--khepra--mcp-blue)](https://registry.modelcontextprotocol.io/?q=khepra)
[![Container](https://img.shields.io/badge/Container-ghcr.io-green?logo=docker)](https://ghcr.io/nouchix/pqc-khepra-mcp)

PQC-Khepra-MCP is a [Model Context Protocol](https://modelcontextprotocol.io) server that you run yourself. It gives Claude, Cursor, VS Code and other MCP clients tools to sign data with a NIST post-quantum algorithm, keep a linked record of what an agent did, and list what is running on a machine.

We publish the source because defenders should be able to read the code that signs their evidence. Read it, test it, teach with it and share it.

| You want to | Cost |
|---|---|
| Read, learn, research, teach, evaluate, test, share | Free, no key |
| Use it in production for a business, agency or other organization | License key: [sales@nouchix.com](mailto:sales@nouchix.com) |
| Offer it to others as a service or inside a product | Written agreement: [sales@nouchix.com](mailto:sales@nouchix.com) |

This is **source-available** software, not open source as the Open Source Initiative defines it, because commercial production use needs a key. The [LICENSE](LICENSE) has the exact terms.

## Free tools

These 14 tools run without a license key:

| Tool | What it does | Status |
|---|---|---|
| `pqc_keygen` | Creates an ML-DSA-87 (FIPS 204) key pair | Real |
| `pqc_sign` | Signs data | Real |
| `pqc_verify` | Verifies a signature | Real |
| `flight_record` | Records an agent's tool calls in a hash-linked local log | Partial |
| `flight_export` | Exports that log | Partial |
| `agent_record` | Records one agent action | Partial |
| `dag_attestation` | Exports the record of the current session | Partial |
| `khepra_get_dag_chain` | Shows the linked history of a record | Real |
| `enumerate_host` | Lists a machine's system details, interfaces and environment | Real |
| `fingerprint_device` | Creates an identity hash for a device | Real |
| `discover_assets` | Lists hosts and services that you can reach | Real |
| `kasa_status` | Shows the status of the agent runtime | Partial |
| `threat_lookup` | Looks up threat indicators in a built-in list | Partial |
| `nist_map` | Looks up NIST controls (up to 25 results) | Real |

*Real* means that the tool does what it says on real inputs. *Partial* means that it works with limits, such as narrow coverage or missing review. The server reports the same status for every tool.

The other tools in this repository need a key. Use `discover_assets` and `enumerate_host` only on systems that you own or have written permission to assess.

## Quick start

**Docker**

```bash
echo '{"jsonrpc":"2.0","method":"tools/list","params":{},"id":1}' \
  | docker run --rm -i -e KHEPRA_MODE=sovereign ghcr.io/nouchix/pqc-khepra-mcp:latest
```

**From source** (Go 1.27.5 or later)

```bash
git clone https://github.com/nouchix/PQC-Khepra-MCP.git
cd PQC-Khepra-MCP
go build -o khepra-mcp ./cmd/khepra-mcp
```

**Add it to Claude Desktop** (`claude_desktop_config.json`), then restart Claude Desktop:

```json
{
  "mcpServers": {
    "khepra": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "-e", "KHEPRA_MODE=sovereign",
        "-v", "/var/lib/khepra:/var/lib/khepra",
        "ghcr.io/nouchix/pqc-khepra-mcp:latest"
      ]
    }
  }
}
```

[Client setup](docs/CLIENT_SETUP.md) covers Windows, Cursor, VS Code, Windsurf, Continue.dev and all settings.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Signatures | ML-DSA-87 (FIPS 204) |
| Key encapsulation | ML-KEM-1024 (FIPS 203) |
| Encryption | AES-256-GCM |

The current source uses the Go Cryptographic Module. It implements these standards. It does **not** have a FIPS 140-3 validation certificate, so do not count it as validated cryptography in a compliance assessment. Releases up to v2.1.0 used earlier algorithms, so use the current version.

## Data and network use

- In `sovereign` mode, which is the default, the server is set up to work without outside connections.
- `agent_record` sends its records to a server only if you set `SOUHIMBOU_ENDPOINT`.
- `dark_crypto_contribute`, a paid tool, shares algorithm and library names with NouchiX when you run it. Do not run it on a system whose details you may not share.
- Other modes and upstream connections that you configure use the network.

**Hosted demo:** `https://mcp.souhimbou.ai/sse` lets you try the server without installing it. Use sample data only. It keeps its records in memory and they do not last.

## Do not send us controlled information

Everything posted on this repository is public. Never post or send us classified information, CUI, export-controlled technical data, customer data, license keys or private keys. That includes logs and screenshots. If it happens, write to [security@nouchix.com](mailto:security@nouchix.com) at once and do not repeat the information.

## What this is not

- **Not a certification.** Results do not make you CMMC, NIST or FedRAMP compliant and are not an authorization or an assessor's decision. Have a qualified person review them before you rely on them.
- **Not an official STIG.** `PQC-01-STIG-V1R1` in `docs/` is NouchiX's own control set in STIG style. DISA did not write or approve it.
- **Not an offensive tool.** Attacks, unauthorized scanning, unlawful surveillance and weapons use are forbidden by the license.
- **Not a safety system.** Do not use it where a failure could injure someone.

## Need more?

KHEPRA Trust OS (KTOS) is our separate commercial product, with its own license. It adds DISA STIG lookups, compliance mapping and evidence tools. Its release notes mark each tool as real, partial or in progress. See [nouchix.com](https://nouchix.com) for plans.

## Contributions are closed

Only NouchiX writes this code. We do not accept pull requests, patches or code from anyone else, so that the origin and ownership of every line stay clear. [CONTRIBUTING.md](CONTRIBUTING.md) explains what you can do instead.

Report vulnerabilities in words to [security@nouchix.com](mailto:security@nouchix.com), not in a public issue. See [SECURITY.md](SECURITY.md).

## Legal

Copyright 2024-2026 SOUHIMBOU DOH KONE LLC, exclusively licensed to SecRed Knowledge Inc., doing business as NouchiX. Patent pending: U.S. Patent Application No. 19/934,209.

NouchiX is a private, independent company. No government body, and no other employer, client or business partner of the people behind NouchiX, makes, sponsors, endorses or supports this software. Names such as DISA, NIST, NSA, STIG and CMMC describe the subject matter only.

The software contains encryption. You are responsible for following U.S. export and sanctions laws. It is provided "as is", without warranty; see the [LICENSE](LICENSE).

**Contact:** [sales@nouchix.com](mailto:sales@nouchix.com) (licenses) · [support@nouchix.com](mailto:support@nouchix.com) (support) · [security@nouchix.com](mailto:security@nouchix.com) (vulnerabilities)
