# cryptinv: visual guide

This section explains how cryptinv works and how it is tested. For every weakness it looks for, it
shows **what the issue is, how the tool finds it, what it reports, how to fix it, and what happens
if an attacker exploits it.**

| Page | What you'll find |
|---|---|
| **[How it works](#how-cryptinv-works)** (below) | The scanning pipeline, from inputs to reports |
| **[Test lab](test-lab.md)** | The virtual environments used to test cryptinv: what is planted in each one, and what the tool must find |
| **[Issue catalog](issue-catalog.md)** | One card per weakness: the issue, detection, example finding, fix, impact if exploited, attacker tools, how to verify, references |
| **[Attack flows](attack-flows.md)** | Step-by-step diagrams of how the most important weaknesses are exploited in practice |

> [!IMPORTANT]
> Attack tools are named so defenders can understand the risk and recognise the techniques.
> Only test systems you own or are explicitly authorized to assess.

---

## How cryptinv works

```mermaid
flowchart LR
    subgraph IN["What it scans"]
        direction TB
        SRC["Source code and<br/>dependency manifests"]
        FS["Certificates, keys,<br/>keystores on disk"]
        CFG["Server configs<br/>SSH, nginx, Apache..."]
        NET["Live TLS endpoints"]
        CLD["Cloud KMS<br/>AWS, Azure, GCP"]
    end

    subgraph SCAN["Scanners"]
        direction TB
        S1["source<br/>pattern rules per language"]
        S2["certs<br/>parse X.509, PEM, DER,<br/>PKCS#12, OpenSSH"]
        S3["config<br/>directive-aware parsers"]
        S4["tls<br/>handshake probes"]
        S5["cloud<br/>read-only API calls"]
    end

    POL{{"Policy engine<br/>classical strength +<br/>post-quantum readiness"}}

    subgraph OUT["Reports"]
        direction TB
        J["cryptinv.json"]
        C["cbom.cdx.json<br/>CycloneDX 1.6 CBOM"]
        M["cryptinv-report.md"]
        V["cryptinv.csv"]
        X["Exit code for CI<br/>--fail-on high"]
    end

    SRC --> S1
    FS --> S2
    CFG --> S3
    NET --> S4
    CLD --> S5
    S1 & S2 & S3 & S4 & S5 --> POL
    POL --> J & C & M & V & X
```

Every finding is rated on **two independent axes**:

```mermaid
quadrantChart
    title Where each algorithm lands
    x-axis "Classically weak" --> "Classically strong"
    y-axis "Quantum-vulnerable" --> "Quantum-safe"
    quadrant-1 "Target state"
    quadrant-2 "Fix the classical weakness first"
    quadrant-3 "Fix now"
    quadrant-4 "Plan PQ migration"
    "MD5 / SHA-1": [0.1, 0.15]
    "DES / 3DES / RC4": [0.12, 0.25]
    "RSA-1024": [0.2, 0.08]
    "TLS 1.0 / 1.1": [0.25, 0.2]
    "AES-CBC no MAC": [0.42, 0.75]
    "RSA-2048 / 3072": [0.7, 0.12]
    "ECDSA / X25519": [0.82, 0.18]
    "AES-256-GCM": [0.72, 0.62]
    "SHA-256 / SHA-3": [0.62, 0.78]
    "ML-KEM / ML-DSA": [0.7, 0.92]
    "X25519MLKEM768": [0.82, 0.7]
```

### Severity legend

| Severity | Meaning | Typical examples |
|---|---|---|
| 🟥 **critical** | Broken today; the data or channel should be treated as exposed | SSLv2/SSLv3, DES, NULL/EXPORT ciphers, RSA below 1024 bits |
| 🟧 **high** | Practically attackable, or required to be removed by standards | MD5, SHA-1, 3DES, RC4, ECB, RSA-1024, TLS 1.0/1.1, disabled cert verification, expired certs |
| 🟨 **medium** | Weak or risky configuration | Static RSA key exchange, unencrypted private keys, certs expiring in 30 days or less, no post-quantum key exchange on a public endpoint |
| 🟦 **low** | Acceptable today, needs planning | RSA-2048, ECDSA, X25519 (quantum-vulnerable), AES-CBC, PBKDF2, rotation disabled |
| ⬜ **info** | Inventory only | AES-GCM, SHA-256, TLS 1.3, ML-KEM, crypto libraries |

### Status vs. quantum safety

| Field | Values | Question it answers |
|---|---|---|
| `status` | `strong` · `acceptable` · `deprecated` · `broken` · `unknown` | Can an attacker break this **today**? |
| `quantum_safe` | `true` · `false` · `null` (depends) | Will this survive a cryptographically relevant **quantum computer** (Shor's algorithm)? |

Run everything shown in this guide yourself:

```bash
pip install -e '.[test,cloud]'
pytest -v                                    # all virtual test labs
python examples/make_demo_keys.py && cryptinv examples/demo -o demo-out   # the demo environment
```
