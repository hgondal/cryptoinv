# Test lab: the virtual environments

cryptinv is tested against **purpose-built vulnerable environments**. Each lab plants known
weaknesses (and known-good controls), runs the scanner, and asserts that every weakness is found,
rated correctly, and that the good items are **not** flagged. Nothing touches a real system:
certificates are generated on the fly, TLS runs on `127.0.0.1`, and the clouds are simulated.

← [Back to the visual guide](README.md) · Details of each weakness: [Issue catalog](issue-catalog.md)

```mermaid
flowchart TB
    subgraph LABS["Virtual test environments"]
        direction LR
        L1["Lab 1<br/>Demo company<br/>examples/demo"]
        L2["Lab 2<br/>Source code<br/>Python, Java, JS, Go"]
        L3["Lab 3<br/>Certs and keys<br/>temp directory"]
        L4["Lab 4<br/>Server configs<br/>SSH, nginx, Apache"]
        L5["Lab 5<br/>Live TLS server<br/>127.0.0.1"]
        L6["Lab 6<br/>AWS account<br/>moto simulator"]
        L7["Lab 7<br/>Azure Key Vault<br/>SDK-shaped fakes"]
        L8["Lab 8<br/>Google Cloud KMS<br/>SDK-shaped fakes"]
        L9["Lab 9<br/>Policy engine<br/>unit tables"]
        L10["Lab 10<br/>End-to-end CLI<br/>reports, CI gate"]
    end
    LABS --> RUN(["pytest"]) --> PASS{"Every planted issue found?<br/>Correct severity?<br/>No false positives?"}
    PASS -- yes --> OK["✅ green build"]
    PASS -- no --> FAIL["❌ test fails, names the missed issue"]
```

| Lab | Environment | How it is built | Test file |
|---|---|---|---|
| [1](#lab-1-demo-company) | A small fictional company with apps, servers and certs | Real files in `examples/demo` + `examples/make_demo_keys.py` | run manually / CLI |
| [2](#lab-2-source-code) | Code snippets in 4 languages | In-memory strings | `tests/test_cryptinv.py` |
| [3](#lab-3-certificates-and-keys) | A filesystem full of certs, keys, SSH keys | Generated in a pytest temp dir | `tests/test_cryptinv.py` |
| [4](#lab-4-server-configurations) | sshd, nginx, Apache configs | In-memory strings | `tests/test_cryptinv.py` |
| [5](#lab-5-live-tls-server) | A real TLS server | Python `ssl` server on a random local port | `tests/test_cryptinv.py` |
| [6](#lab-6-aws-account) | An AWS account with KMS, ACM, load balancer | `moto` (full AWS API simulator) | `tests/test_cloud.py` |
| [7](#lab-7-azure-key-vault) | A Key Vault with keys and certs | Fake clients with the Azure SDK's shapes | `tests/test_cloud.py` |
| [8](#lab-8-google-cloud-kms) | A GCP project with key rings | Fake client with the GCP SDK's shapes | `tests/test_cloud.py` |
| [9](#lab-9-policy-engine) | Algorithm and cipher-suite tables | Parametrized unit tests | both |
| [10](#lab-10-end-to-end-cli) | Full CLI runs | Temp project + output dir | both |

---

## Lab 1: Demo company

A fictional company's estate: two apps with legacy crypto, an nginx web server, an SSH server,
and four certificates/keys. Build and scan it:

```bash
python examples/make_demo_keys.py
cryptinv examples/demo -o demo-out
```

```mermaid
flowchart LR
    subgraph APP["app/"]
        P1["payments.py"]
        P2["Client.java"]
        P3["server.go"]
        P4["requirements.txt"]
    end
    subgraph ETC["etc/"]
        N["nginx/nginx.conf"]
        S["ssh/sshd_config"]
    end
    subgraph CERTS["certs/ (generated)"]
        C1["legacy-vpn.crt"]
        C2["web.crt + web.key"]
        C3["api.crt + api.key"]
    end

    P1 --> F1["🟧 MD5 token"]
    P1 --> F2["🟧 AES in ECB mode"]
    P1 --> F3["🟧 3DES imported"]
    P1 --> F4["🟦 RSA-2048 signing key"]
    P1 --> F5["🟦 PBKDF2 600k"]
    P2 --> F6["🟧 3DES DESede/CBC"]
    P2 --> F7["🟧 RSA-1024 keygen"]
    P2 --> G1["⬜ AES-GCM ✓"]
    P3 --> G2["⬜ X25519MLKEM768 ✓ PQ"]
    P4 --> G3["⬜ library inventory"]
    N --> F8["🟧 TLS 1.0 and 1.1 enabled"]
    N --> F9["🟧 DES-CBC3-SHA suite"]
    N --> F10["🟨 AES128-SHA static RSA"]
    S --> F11["🟧 SHA-1 KEX and ssh-rsa"]
    S --> G4["⬜ sntrup761 hybrid PQ ✓"]
    C1 --> F12["🟧 expired + RSA-1024"]
    C2 --> F13["🟨 expires in 20 days"]
    C2 --> F14["🟨 unencrypted private key"]
    C3 --> G5["⬜ encrypted key ✓"]

    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef med fill:#fff3bf,stroke:#e6a700,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class F1,F2,F3,F6,F7,F8,F9,F11,F12 high
    class F10,F13,F14 med
    class F4,F5 low
    class G1,G2,G3,G4,G5 good
```

| Planted in | Weakness | What cryptinv looks for | Reported as | Fix | Card |
|---|---|---|---|---|---|
| `payments.py:6` | `hashlib.md5(user)` used for tokens | `md5` token in code | 🟧 high · broken · `MD5` | SHA-256 / HMAC-SHA-256 | [MD5](issue-catalog.md#weak-hash) |
| `payments.py:9` | `AES.new(key, AES.MODE_ECB)` encrypting card numbers | `MODE_ECB`, `/ECB/`, `modes.ECB` | 🟧 high · broken · `ECB` | AES-GCM | [ECB](issue-catalog.md#ecb) |
| `payments.py:2` | `from Crypto.Cipher import DES3` | `DES3`, `DESede`, `3des`, `des-ede3` | 🟧 high · broken · `3DES` | AES-GCM | [3DES](issue-catalog.md#3des) |
| `payments.py:12` | `rsa.generate_private_key(key_size=2048)` | RSA + `key_size=` within 15 lines | 🟦 low · `RSA-2048` · quantum-vulnerable | plan ML-DSA | [Quantum-vulnerable](issue-catalog.md#quantum-vulnerable) |
| `payments.py:15` | `pbkdf2_hmac("sha256", ..., 600_000)` | `pbkdf2` | 🟦 low · acceptable | check iterations / Argon2id | [PBKDF2](issue-catalog.md#pbkdf2) |
| `Client.java:5` | `Cipher.getInstance("DESede/CBC/PKCS5Padding")` | `DESede` | 🟧 high · broken · `3DES` | AES-GCM | [3DES](issue-catalog.md#3des) |
| `Client.java:6-7` | `KeyPairGenerator("RSA")` + `initialize(1024)` | `.initialize(N)` attached to the nearest RSA line | 🟧 high · broken · `RSA-1024` | ≥ 3072-bit / ECC | [Small RSA](issue-catalog.md#rsa-small) |
| `Client.java:8` | `AES/GCM/NoPadding` | AES + mode | ⬜ info · strong | none (control) | |
| `server.go:5` | `tls.X25519MLKEM768` | hybrid PQ names | ⬜ info · strong · quantum-safe | none (control) | [PQ-ready](issue-catalog.md#pq-ready) |
| `nginx.conf:5` | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3` | protocol list, honouring `+`/`-`/`!` | 🟧 high · deprecated · `TLSv1.0`, `TLSv1.1` | `TLSv1.2 TLSv1.3` | [TLS 1.0/1.1](issue-catalog.md#tls10-11) |
| `nginx.conf:6` | `DES-CBC3-SHA` in `ssl_ciphers` | each suite parsed into kex/cipher/MAC; `!` entries skipped | 🟧 high · broken | remove 3DES suites | [3DES](issue-catalog.md#3des) |
| `nginx.conf:6` | `AES128-SHA` | suite without (EC)DHE = static RSA | 🟨 medium · deprecated · `RSA-KEX` | ECDHE suites only | [Static RSA](issue-catalog.md#static-rsa-kex) |
| `sshd_config:2` | `diffie-hellman-group14-sha1` | SSH algorithm table | 🟧 high · broken · `SHA-1` | `mlkem768x25519-sha256` | [SSH SHA-1](issue-catalog.md#ssh-sha1) |
| `sshd_config:5` | `ssh-rsa` host key algorithm | SSH algorithm table | 🟧 high · broken · `SHA-1` | `rsa-sha2-512`, `ssh-ed25519` | [SSH SHA-1](issue-catalog.md#ssh-sha1) |
| `legacy-vpn.crt` | Expired 12 days ago, RSA-1024 | X.509 parse: `not_after`, key size | 🟧 high · broken | reissue ECDSA P-256 / RSA-3072 | [Expired cert](issue-catalog.md#expired-cert) |
| `web.crt` | Expires in 20 days | `days_until_expiry ≤ 30` | 🟨 medium | renew / automate (ACME) | [Expiring cert](issue-catalog.md#expiring-cert) |
| `web.key` | `-----BEGIN RSA PRIVATE KEY-----`, no passphrase | PEM block loads with `password=None` | 🟨 medium | KMS/HSM/secret store | [Unencrypted key](issue-catalog.md#unencrypted-key) |
| `api.key` | `ENCRYPTED PRIVATE KEY` | encrypted PEM label | ⬜ info | none (control) | [Encrypted key](issue-catalog.md#encrypted-key) |

**Result:** 47 findings: 0 critical · 11 high · 3 medium · 12 low · 21 info.

---

## Lab 2: Source code

Four snippets cover Python, Java, JavaScript and Go, plus **negative controls** that must
*not* be flagged.

```mermaid
flowchart LR
    subgraph PY["Python snippet"]
        a1["hashlib.md5()"] --> r1["🟧 MD5"]
        a2["rsa.generate_private_key(...<br/>key_size=1024) over 2 lines"] --> r2["🟧 RSA-1024"]
        a3["AES.MODE_ECB"] --> r3["🟧 ECB"]
        a4["DES.new(key, DES.MODE_CBC)"] --> r4["🟥 DES"]
        a5["requests.get(url, verify=False)"] --> r5["🟧 cert verification disabled"]
        a6["ssl.PROTOCOL_TLSv1"] --> r6["🟧 TLS 1.0"]
        a7["'DESCRIPTION ... des' text"] --> r7["✅ NOT flagged"]
    end
    subgraph JV["Java snippet"]
        b1["AES/ECB/PKCS5Padding"] --> s1["🟧 AES-ECB"]
        b2["getInstance SHA-1"] --> s2["🟧 SHA-1"]
        b3["RSA + initialize 1024"] --> s3["🟧 RSA-1024"]
    end
    subgraph JS["JavaScript snippet"]
        c1["aes-256-gcm"] --> t1["⬜ AES-256-GCM"]
        c2["modulusLength: 4096"] --> t2["🟦 RSA-4096"]
        c3["NODE_TLS_REJECT_UNAUTHORIZED = '0'"] --> t3["🟧 cert verification disabled"]
    end
    subgraph GO["Go snippet"]
        d1["tls.VersionTLS10"] --> u1["🟧 TLS 1.0"]
        d2["InsecureSkipVerify: true"] --> u2["🟧 cert verification disabled"]
        d3["tls.X25519MLKEM768"] --> u3["⬜ hybrid PQ ✓"]
        d4["no false X25519 finding"] --> u4["✅ NOT flagged"]
    end
    classDef crit fill:#ffc9c9,stroke:#c92a2a,color:#000
    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class r4 crit
    class r1,r2,r3,r5,r6,s1,s2,s3,t3,u1,u2 high
    class t2 low
    class r7,t1,u3,u4 good
```

**How detection works:** each line is matched against ~50 rules. Boundaries treat `_ . / -` as
separators (so `md5Hex` and `hashlib.md5` both match, but `description` does not match `DES`).
Short ambiguous tokens (`DES`, `DH`, `IDEA`) are case-sensitive. A longer, more specific match
wins (`3DES` suppresses the `DES` inside it). Key sizes on a later line (`key_size=`,
`initialize()`, `modulusLength`) are attached to the nearest RSA/DSA/DH finding within 15 lines.

---

## Lab 3: Certificates and keys

```mermaid
flowchart LR
    T[("pytest tmp dir")] --> k1["weak.key<br/>RSA-1024, PKCS8, no password"]
    T --> k2["ec-enc.key<br/>P-256, encrypted"]
    T --> k3["expired.crt<br/>expired 5 days ago"]
    T --> k4["good.der<br/>P-256 cert, DER"]
    T --> k5["authorized_keys<br/>ssh-ed25519"]
    T --> k6["values.yaml<br/>cert embedded in YAML"]
    T --> k7["SHA-1-signed cert<br/>(skipped if library refuses)"]

    k1 --> f1["🟧 RSA-1024 broken<br/>+ unencrypted key warning"]
    k2 --> f2["⬜ encrypted = true"]
    k3 --> f3["🟧 high: EXPIRED"]
    k4 --> f4["🟦 ECC-256, curve secp256r1"]
    k5 --> f5["🟦 ED25519 quantum-vulnerable"]
    k6 --> f6["🟦 certificate found inside YAML"]
    k7 --> f7["🟧 high: SHA-1 signature"]
    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class f1,f3,f7 high
    class f4,f5,f6 low
    class f2 good
```

**How detection works:** files are picked by extension (`.pem .crt .der .key .p12 .pfx .jks …`),
SSH names (`authorized_keys`, `id_*`, `ssh_host_*`), or by sniffing any text file for
`-----BEGIN`. Each block is fully parsed with the `cryptography` library: key type and size,
curve, signature hash, validity, SANs, CA flag, SHA-256 fingerprint. Private keys are loaded
with **no password**, and success means the key is stored unencrypted.

---

## Lab 4: Server configurations

```mermaid
flowchart TB
    subgraph SSHD["sshd_config"]
        s1["Ciphers aes128-cbc, chacha20-poly1305"]
        s2["MACs hmac-md5, hmac-sha2-256"]
        s3["KexAlgorithms mlkem768x25519-sha256,<br/>diffie-hellman-group1-sha1"]
        s4["HostKeyAlgorithms ssh-rsa, ssh-ed25519"]
    end
    subgraph NGX["nginx.conf"]
        n1["ssl_protocols TLSv1 TLSv1.1 TLSv1.2"]
        n2["ssl_ciphers ...:DES-CBC3-SHA:!aNULL:HIGH"]
    end
    subgraph AP["Apache ssl.conf"]
        a1["SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"]
        a2["SSLCipherSuite RC4-SHA"]
    end
    s1 --> r1["🟦 AES-128-CBC"]
    s2 --> r2["🟨 HMAC-MD5"]
    s3 --> r3["⬜ hybrid PQ ✓ and 🟧 DH-1024 broken"]
    s4 --> r4["🟧 SHA-1 and 🟦 ED25519"]
    n1 --> r5["🟧 TLS 1.0, TLS 1.1"]
    n2 --> r6["🟧 DES-CBC3-SHA<br/>✅ !aNULL and HIGH ignored"]
    a1 --> r7["only TLS 1.2 + 1.3 remain ✅<br/>modifiers evaluated correctly"]
    a2 --> r8["🟧 RC4-SHA broken"]
    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef med fill:#fff3bf,stroke:#e6a700,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class r3,r4,r5,r6,r8 high
    class r2 med
    class r1 low
    class r7 good
```

**How detection works:** configs are parsed **directive by directive**, not with free-text
matching. That's why `!MD5` and `-TLSv1` count as *exclusions*, and `all -SSLv3 -TLSv1 -TLSv1.1`
evaluates to exactly TLS 1.2 and 1.3. Each cipher suite is split into key exchange,
authentication, bulk cipher and MAC, and the worst component sets the rating.

---

## Lab 5: Live TLS server

A real TLS server is started inside the test on a random local port, with a self-signed RSA-2048
certificate and TLS 1.2–1.3 only. cryptinv then probes it like any remote endpoint.

```mermaid
sequenceDiagram
    autonumber
    participant T as pytest
    participant S as Local TLS server<br/>127.0.0.1:random
    participant C as cryptinv tls scanner
    T->>S: start (self-signed RSA-2048, min TLS 1.2)
    T->>C: scan_endpoint(..., enumerate_ciphers=True)
    C->>S: default handshake
    S-->>C: TLS 1.3 + cert
    loop each version 1.0, 1.1, 1.2, 1.3
        C->>S: handshake pinned to that version
        S-->>C: accept or reject
    end
    loop each TLS 1.2 cipher suite (8 in parallel)
        C->>S: handshake offering only that suite
        S-->>C: accept or reject
    end
    C->>S: validating handshake (system trust store)
    S-->>C: ❌ self-signed, chain invalid
    opt OpenSSL 3.5+ available
        C->>S: TLS 1.3 offering only X25519MLKEM768
    end
    C-->>T: findings
    Note over T: assert protocols == {TLSv1.2, TLSv1.3}<br/>assert cert RSA, chain_valid False, severity high<br/>assert more than 3 suites, ECDHE among them
```

---

## Lab 6: AWS account

The AWS API is simulated by [moto](https://github.com/getmoto/moto), so the real `boto3` calls,
pagination and response shapes are exercised.

```mermaid
flowchart LR
    subgraph ACCT["Simulated AWS account, us-east-1"]
        subgraph KMS["KMS"]
            k1["AES key, rotation ON<br/>alias/app-data"]
            k2["AES key, rotation OFF"]
            k3["RSA_2048 SIGN_VERIFY"]
            k4["ECC_NIST_P256 SIGN_VERIFY"]
        end
        subgraph ACM["ACM"]
            c1["Imported cert<br/>expires in 10 days"]
        end
        subgraph ELB["Application Load Balancer"]
            l1["HTTPS :443<br/>ELBSecurityPolicy-2016-08"]
            l2["HTTPS :8443<br/>ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"]
        end
    end
    k1 --> g1["⬜ AES-256-GCM, rotated ✓"]
    k2 --> f1["🟦 rotation disabled"]
    k3 --> f2["🟦 RSA-2048 quantum-vulnerable"]
    k4 --> f3["🟦 ECDSA-256 quantum-vulnerable"]
    c1 --> f4["🟨 expiring + imported:<br/>ACM will NOT auto-renew"]
    l1 --> f5["🟧 TLS 1.0 / 1.1 accepted"]
    l1 --> f6["🟨 no post-quantum key exchange"]
    l2 --> g2["⬜ hybrid ML-KEM ✓"]
    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef med fill:#fff3bf,stroke:#e6a700,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class f5 high
    class f4,f6 med
    class f1,f2,f3 low
    class g1,g2 good
```

Also tested: a session where **every API call is denied**. The scan must report three
"not inventoried" coverage gaps (KMS, ACM, ELB) and must not crash or silently return nothing.
An SDK-coverage test fails if AWS adds a new KMS key type that cryptinv doesn't know about.

---

## Lab 7: Azure Key Vault

```mermaid
flowchart LR
    subgraph V["Fake vault https://v.vault.azure.net"]
        a["rsa-hsm<br/>RSA-HSM 2048, Rotate policy"]
        b["ec-sw<br/>EC P-384 software, Notify only"]
        c["cert-backing<br/>managed key of a certificate"]
        d["noperm<br/>RSA 1024, rotation policy Forbidden"]
        e["web certificate<br/>P-256"]
    end
    a --> ra["⬜ HSM, rotation ✓<br/>🟦 quantum-vulnerable"]
    b --> rb["🟦 software-protected + rotation disabled"]
    c --> rc["✅ skipped: reported via its certificate"]
    d --> rd["🟧 RSA-1024 broken<br/>rotation unknown (permission)"]
    e --> re["🟦 certificate parsed from DER"]
    classDef high fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class rd high
    class ra,rb,re low
    class rc good
```

---

## Lab 8: Google Cloud KMS

```mermaid
flowchart LR
    P["project: proj"] --> LOC{"list_locations"}
    LOC --> G["global"]
    LOC --> E["europe-west1<br/>(no key rings)"]
    G --> R["keyRings/r1"]
    R --> k1["data: symmetric, HSM, 90-day rotation"]
    R --> k2["legacy: symmetric, SOFTWARE, no rotation"]
    R --> k3["signer: RSA_SIGN_PKCS1_2048, HSM"]
    R --> k4["pq: PQ_SIGN_ML_DSA_65, HSM"]
    k1 --> f1["⬜ rotation 90 days ✓"]
    k2 --> f2["🟦 software + rotation disabled"]
    k3 --> f3["🟦 RSA-2048 quantum-vulnerable"]
    k4 --> f4["⬜ ML-DSA quantum-safe ✓"]
    classDef low fill:#d0ebff,stroke:#1971c2,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class f2,f3 low
    class f1,f4 good
```

An SDK-coverage test fails if Google adds a Cloud KMS algorithm that cryptinv can't classify.

---

## Lab 9: Policy engine

Table-driven tests pin the rating of each algorithm, so a policy change is always deliberate:

| Input | Expected status | Quantum-safe |
|---|---|---|
| `md5`, `SHA1`, `DESede` | broken | ✗ |
| `RSA` 1024 | broken | ✗ |
| `RSA` 2048 | acceptable | ✗ |
| `AES-256` ECB | broken | ✓ (algorithm), ✗ (mode) |
| `AES-256` GCM, `sha256` | strong | ✓ |
| `kyber` (ML-KEM) | strong | ✓ |
| `TLSv1` | deprecated | ✗ |
| `ECDHE-RSA-AES128-GCM-SHA256` | acceptable | ✗ (ECDHE) |
| `DES-CBC3-SHA`, `TLS_RSA_WITH_RC4_128_MD5` | broken | ✗ |
| `AES256-SHA` | deprecated (static RSA) | ✗ |
| `TLS_AES_256_GCM_SHA384` | strong | depends on group |
| `EECDH+AESGCM` (nginx shorthand) | acceptable | ✗ |

## Lab 10: End-to-end CLI

```mermaid
flowchart LR
    A["temp project<br/>a.py: md5 + sha256<br/>node_modules/x.js: md5"] --> B["cryptinv proj --fail-on high"]
    B --> C{"exit code"}
    C -- "1 (MD5 is high)" --> D["✅ CI gate works"]
    B --> E["node_modules excluded ✅"]
    B --> F["4 reports written:<br/>JSON, CycloneDX 1.6, Markdown, CSV ✅"]
    F --> G["cryptinv proj --baseline cryptinv.json"]
    G --> H["known findings suppressed,<br/>exit 0 ✅"]
```

The cloud CLI test runs `cryptinv --aws` against Lab 6. It checks that the Markdown report has
the *Cloud keys* table (alias shown, rotation **no** highlighted) and that the CBOM types keys as
`secret-key` / `private-key`.
