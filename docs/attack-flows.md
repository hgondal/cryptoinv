# Attack flows

How the weaknesses in the [issue catalog](issue-catalog.md) are exploited in practice, and
**where cryptinv would have caught each one first**. Each flow is shown at the level of
understanding, not as a how-to.

← [Back to the visual guide](README.md)

| # | Flow | Weaknesses involved |
|---|---|---|
| 1 | [Man-in-the-middle when certificate checks are off](#mitm-cert-verification-disabled) | [#24](issue-catalog.md#cert-verify-disabled), [#28](issue-catalog.md#untrusted-chain), [#17](issue-catalog.md#null-export-anon) |
| 2 | [Harvest now, decrypt later](#harvest-now-decrypt-later) | [#13](issue-catalog.md#quantum-vulnerable), [#23](issue-catalog.md#no-pq-kex) |
| 3 | [Stolen private key → impersonation and retroactive decryption](#stolen-private-key) | [#29](issue-catalog.md#unencrypted-key), [#18](issue-catalog.md#static-rsa-kex), [#30](issue-catalog.md#pkcs12-nopass) |
| 4 | [Padding oracle on unauthenticated CBC](#padding-oracle) | [#9](issue-catalog.md#cbc-unauth), [#15](issue-catalog.md#ssl) |
| 5 | [ECB block cut-and-paste](#ecb-cut-and-paste) | [#8](issue-catalog.md#ecb) |
| 6 | [Protocol downgrade to legacy TLS](#legacy-tls-downgrade) | [#15](issue-catalog.md#ssl), [#16](issue-catalog.md#tls10-11), [#6](issue-catalog.md#rc4), [#5](issue-catalog.md#3des) |
| 7 | [Password database cracking](#password-cracking) | [#1](issue-catalog.md#weak-hash), [#2](issue-catalog.md#sha1), [#3](issue-catalog.md#pbkdf2) |
| 8 | [Hash-collision certificate forgery](#collision-forgery) | [#1](issue-catalog.md#weak-hash), [#27](issue-catalog.md#sha1-cert) |
| 9 | [Weak RSA key factoring](#weak-rsa) | [#10](issue-catalog.md#rsa-small) |
| 10 | [Expired certificate → blind spot](#expired-cert-blind-spot) | [#25](issue-catalog.md#expired-cert), [#26](issue-catalog.md#expiring-cert), [#34](issue-catalog.md#acm-imported) |

---

<a id="mitm-cert-verification-disabled"></a>
## 1. Man-in-the-middle when certificate checks are off

**Planted in:** [Lab 2](test-lab.md#lab-2-source-code) (`verify=False`, `InsecureSkipVerify: true`,
`NODE_TLS_REJECT_UNAUTHORIZED='0'`).

```mermaid
sequenceDiagram
    autonumber
    participant App as App with verify=False
    participant Atk as Attacker in the path<br/>(rogue Wi-Fi, ARP/DNS spoofing)
    participant API as Real API server
    App->>Atk: TLS ClientHello to api.example.com
    Atk-->>App: Attacker's own self-signed certificate
    Note over App: Certificate check disabled,<br/>so the handshake succeeds ❌
    App->>Atk: Authorization: Bearer <token>, request body
    Atk->>API: Forwards the request (as the app)
    API-->>Atk: Response with customer data
    Atk-->>App: Response (optionally modified)
    Note over Atk: Attacker now holds the API token<br/>and can read or alter every message
```

| | |
|---|---|
| **Attacker needs** | A position on the network path: shared Wi-Fi, a compromised router, ARP/DNS/LLMNR spoofing, a malicious proxy |
| **Typical tools** | mitmproxy, Burp Suite, bettercap, sslsplit, Responder |
| **Impact** | Stolen credentials and tokens, data theft, injected responses (malicious updates, altered payments) |
| **cryptinv catches it** | 🟧 `CERT-VERIFY-DISABLED` at the exact file and line, before the code ships (use `--fail-on high` in CI) |
| **Break the chain** | Remove the bypass; pin or explicitly trust internal CAs; enable HSTS on web front ends |

---

<a id="harvest-now-decrypt-later"></a>
## 2. Harvest now, decrypt later

**Planted in:** [Lab 6](test-lab.md#lab-6-aws-account) (`ELBSecurityPolicy-2016-08` has no PQ
key exchange) vs. the PQ listener; [Lab 1](test-lab.md#lab-1-demo-company) `server.go` (hybrid ✓).

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant S as Server (ECDHE only)
    participant Adv as Adversary recording traffic
    participant Q as Future quantum computer
    rect rgb(255, 243, 191)
    Note over U,Adv: Today
    U->>S: TLS 1.3 handshake, X25519 key share
    S-->>U: X25519 key share, encrypted session
    Adv-->>Adv: Passively records the full session
    end
    rect rgb(255, 216, 176)
    Note over Adv,Q: Years later
    Adv->>Q: Recorded key shares
    Q-->>Adv: Shor's algorithm recovers the X25519 secret
    Adv-->>Adv: Decrypts the recorded session ❌
    end
    rect rgb(211, 249, 216)
    Note over U,S: With hybrid X25519MLKEM768
    U->>S: X25519 + ML-KEM-768 key shares
    Note over Adv,Q: Recovering X25519 alone is not enough.<br/>ML-KEM still protects the session ✅
    end
```

| | |
|---|---|
| **Attacker needs** | Today, only passive access to traffic (ISP, cloud backbone, subsea cable tap). Later, a cryptographically relevant quantum computer |
| **Typical tools** | Bulk traffic capture now; Shor's algorithm later. No such quantum computer is publicly known today |
| **Impact** | Long-lived secrets (health, financial, government, IP, credentials still in use) exposed retroactively |
| **cryptinv catches it** | 🟨 "no post-quantum key exchange" per endpoint and load-balancer listener; 🟦 every RSA/ECC use counted as quantum-vulnerable; ⬜ PQ-ready assets listed |
| **Break the chain** | Enable hybrid ML-KEM (TLS `X25519MLKEM768`, SSH `mlkem768x25519-sha256`, AWS `-PQ-` policies) |

---

<a id="stolen-private-key"></a>
## 3. Stolen private key → impersonation and retroactive decryption

**Planted in:** [Lab 1](test-lab.md#lab-1-demo-company) (`certs/web.key` unencrypted + nginx
`AES128-SHA` static-RSA suite); [Lab 3](test-lab.md#lab-3-certificates-and-keys) (`weak.key`).

```mermaid
flowchart LR
    A["Key file readable<br/>web.key, no passphrase"] --> B{"How it leaks"}
    B --> B1["Committed to Git<br/>or baked into an image"]
    B --> B2["Path traversal / LFI<br/>reads the file"]
    B --> B3["Backup or snapshot<br/>copied"]
    B --> B4["Compromised host<br/>file looting"]
    B1 & B2 & B3 & B4 --> K["Attacker has the private key"]
    K --> I1["Impersonate the server<br/>(MITM with a valid cert)"]
    K --> I2["Decrypt recorded sessions<br/>that used static RSA kex"]
    K --> I3["Sign tokens / code<br/>JWT, SAML, packages"]
    K --> I4["SSH into hosts<br/>that trust the key"]
    classDef bad fill:#ffd8b0,stroke:#d9480f,color:#000
    class K,I1,I2,I3,I4 bad
```

| | |
|---|---|
| **Typical tools** | trufflehog, gitleaks (attackers scan public repos and images too); Wireshark (decrypts captures given an RSA key used with static RSA key exchange) |
| **Impact** | Full impersonation of the service; retroactive decryption (static RSA only); forged signed artifacts |
| **cryptinv catches it** | 🟨 unencrypted private key (with path); 🟨 static RSA suites that make past traffic decryptable; 🟨 PKCS#12 with no password |
| **Break the chain** | Keys in KMS/HSM/secret managers; ECDHE-only suites (forward secrecy); revoke and rotate any key that ever leaked |

---

<a id="padding-oracle"></a>
## 4. Padding oracle on unauthenticated CBC

```mermaid
sequenceDiagram
    autonumber
    participant Atk as Attacker
    participant Srv as Server decrypting<br/>AES-CBC cookie, no MAC
    Atk->>Atk: Captures an encrypted cookie
    loop For each byte (up to 256 guesses)
        Atk->>Srv: Cookie with one byte of the previous block changed
        alt padding valid
            Srv-->>Atk: 200 / "invalid user"
        else padding invalid
            Srv-->>Atk: 500 / "padding error" (or slower response)
        end
    end
    Note over Atk: The difference between responses reveals<br/>one plaintext byte per ~128 requests on average
    Atk->>Atk: Full plaintext recovered, then a forged cookie<br/>(e.g. role=admin) encrypted without the key ❌
```

| | |
|---|---|
| **Typical tools** | PadBuster, padding-oracle-attacker, Burp Suite extensions; in TLS: POODLE (SSLv3), Lucky Thirteen |
| **Impact** | Decrypt and forge session tokens, view-state and encrypted parameters without knowing the key |
| **cryptinv catches it** | 🟦 CBC/CTR modes in code and configs; 🟥 SSLv3 |
| **Break the chain** | AEAD (AES-GCM, ChaCha20-Poly1305); or encrypt-then-MAC with constant-time checks and uniform errors |

---

<a id="ecb-cut-and-paste"></a>
## 5. ECB block cut-and-paste

**Planted in:** [Lab 1](test-lab.md#lab-1-demo-company) `payments.py:9`; [Lab 2](test-lab.md#lab-2-source-code) (`AES/ECB/PKCS5Padding`).

```mermaid
flowchart TB
    subgraph P["Plaintext profile, split into 16-byte blocks"]
        p1["email=al@x.com&u"] --- p2["id=10&role=user"] --- p3["padding"]
    end
    subgraph E["ECB: each block encrypted independently"]
        c1["C1"] --- c2["C2"] --- c3["C3"]
    end
    subgraph A["Attacker-chosen email puts 'admin' in its own block"]
        x1["email=aaaaaaaaaa"] --- x2["admin + padding"] --- x3["..."]
    end
    P --> E
    A --> X["Ciphertext block X2 = encrypt of 'admin'"]
    E --> F["Forged token: C1 + C2 + X2<br/>decrypts to role=admin ❌"]
    X --> F
    classDef bad fill:#ffd8b0,stroke:#d9480f,color:#000
    class F bad
```

| | |
|---|---|
| **Also leaks** | Identical plaintexts → identical ciphertexts (equal card numbers or passwords are visible as equal) |
| **Typical tools** | Burp Suite (Sequencer/Comparer to spot repeating 16-byte blocks), custom scripts |
| **cryptinv catches it** | 🟧 `ECB` / `AES-ECB` at the line, including Java's silent default `Cipher.getInstance("AES")` |
| **Break the chain** | AES-GCM with a unique nonce; tokenization for card data |

---

<a id="legacy-tls-downgrade"></a>
## 6. Protocol downgrade to legacy TLS

**Planted in:** [Lab 1](test-lab.md#lab-1-demo-company) / [Lab 4](test-lab.md#lab-4-server-configurations)
(`ssl_protocols TLSv1 TLSv1.1 …`, `DES-CBC3-SHA`, `RC4-SHA`); [Lab 6](test-lab.md#lab-6-aws-account) (2016 ELB policy).

```mermaid
sequenceDiagram
    autonumber
    participant C as Old or misconfigured client
    participant M as Attacker (MITM)
    participant S as Server still accepting<br/>TLS 1.0 + 3DES/RC4
    C->>M: ClientHello (TLS 1.2)
    M--xC: Connection dropped deliberately
    C->>M: Retry with TLS 1.0 (insecure fallback)
    M->>S: ClientHello TLS 1.0
    S-->>M: Accepts TLS 1.0 with a legacy CBC/3DES/RC4 suite ❌
    Note over M,S: Session now exposed to BEAST (TLS 1.0 CBC),<br/>Sweet32 (3DES), RC4 biases, POODLE (SSLv3)
```

| | |
|---|---|
| **Typical tools** | bettercap, mitmproxy, TLS-Attacker; detection by testssl.sh, sslscan, nmap `ssl-enum-ciphers` |
| **Impact** | Cookie and credential recovery from long-lived sessions; PCI DSS non-compliance on its own |
| **cryptinv catches it** | 🟧 each enabled legacy protocol and broken suite, per config line, live endpoint or ELB listener |
| **Break the chain** | TLS 1.2+ with ECDHE + AEAD only; `TLS_FALLBACK_SCSV` (built into modern stacks) |

---

<a id="password-cracking"></a>
## 7. Password database cracking

**Planted in:** [Lab 1](test-lab.md#lab-1-demo-company) (`hashlib.md5`, PBKDF2).

```mermaid
flowchart LR
    L["Database leak<br/>SQL injection, backup, insider"] --> H["Password hashes"]
    H --> Q{"How were they hashed?"}
    Q -- "MD5 / SHA-1, unsalted" --> F1["Lookup tables:<br/>common passwords instantly"]
    Q -- "MD5 / SHA-x, salted" --> F2["GPU cracking:<br/>billions of guesses per second"]
    Q -- "PBKDF2, low iterations" --> F3["GPU cracking:<br/>thousands to millions per second"]
    Q -- "Argon2id / bcrypt / scrypt" --> F4["Slow and memory-hard:<br/>only weak passwords fall ✅"]
    F1 & F2 & F3 --> R["Credential stuffing on<br/>email, VPN, banking ❌"]
    classDef bad fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class F1,F2,R bad
    class F4 good
```

| | |
|---|---|
| **Typical tools** | hashcat (MD5 mode 0, SHA-1 100, PBKDF2-SHA256 10900, bcrypt 3200), John the Ripper, rockyou-style wordlists plus rules |
| **cryptinv catches it** | 🟧 MD5/SHA-1 in code; 🟦 PBKDF2 flagged for an iteration review; ⬜ Argon2/bcrypt/scrypt inventoried as strong |
| **Break the chain** | Argon2id; rehash on next login; MFA to blunt credential stuffing |

---

<a id="collision-forgery"></a>
## 8. Hash-collision certificate forgery

```mermaid
sequenceDiagram
    autonumber
    participant Atk as Attacker
    participant CA as CA still signing with MD5 / SHA-1
    participant V as Victim browser or device
    Atk->>Atk: Crafts two certificate requests with the same hash:<br/>A = innocent site, B = rogue CA / code signing
    Atk->>CA: Submits request A
    CA-->>Atk: Signs A (signature covers the hash)
    Atk->>Atk: Copies the signature onto B (same hash = valid signature)
    Atk->>V: Presents B, a "trusted" CA or signing cert ❌
    V-->>V: Accepts certificates or code issued by the attacker
```

| | |
|---|---|
| **Typical tools** | HashClash (MD5 chosen-prefix), SHA-1 "Shambles" research code, GPU clusters |
| **Real-world** | 2008 rogue CA (MD5); Flame malware (2012) forged Microsoft code signing |
| **cryptinv catches it** | 🟧 MD5/SHA-1-signed certificates on disk, on endpoints and in cloud certificate stores |
| **Break the chain** | SHA-256+ signatures everywhere; retire legacy internal CAs |

---

<a id="weak-rsa"></a>
## 9. Weak RSA key factoring

**Planted in:** [Lab 1](test-lab.md#lab-1-demo-company) (`Client.java` RSA-1024, `legacy-vpn.crt` RSA-1024);
[Lab 7](test-lab.md#lab-7-azure-key-vault) (Azure RSA-1024).

```mermaid
flowchart LR
    P["Public key / certificate<br/>(public by design)"] --> S{"Modulus size"}
    S -- "512 bits" --> A["Factored in hours,<br/>under $100 of cloud compute"]
    S -- "768–829 bits" --> B["Factored publicly<br/>(RSA-768 in 2009, RSA-250 in 2020)"]
    S -- "1024 bits" --> C["Within reach of<br/>well-funded attackers"]
    S -- "2048+ bits" --> D["Safe classically ✅<br/>quantum-vulnerable later"]
    A & B & C --> K["Private key derived ❌<br/>impersonate, sign, decrypt"]
    classDef bad fill:#ffd8b0,stroke:#d9480f,color:#000
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#000
    class A,B,C,K bad
    class D good
```

| | |
|---|---|
| **Typical tools** | CADO-NFS, msieve, YAFU, RsaCtfTool (for structurally weak keys) |
| **cryptinv catches it** | 🟥 < 1024 and 🟧 < 2048 bits in code, files, endpoints and cloud KMS |
| **Break the chain** | RSA-3072+/ECDSA P-256/Ed25519 now, ML-DSA/ML-KEM later |

---

<a id="expired-cert-blind-spot"></a>
## 10. Expired certificate → blind spot

```mermaid
flowchart LR
    E["Certificate on a TLS inspection<br/>or monitoring device expires"] --> D["Device stops decrypting<br/>and inspecting traffic"]
    D --> X["Attacker exfiltrates data<br/>over encrypted channels, unseen"]
    E --> O["Or: public service outage,<br/>users told to click through warnings"]
    O --> M["Users trained to accept<br/>bad certificates → MITM risk"]
    classDef bad fill:#ffd8b0,stroke:#d9480f,color:#000
    class X,M bad
```

| | |
|---|---|
| **Real-world** | Equifax 2017: an expired certificate on a traffic-inspection device left exfiltration undetected for ~76 days (GAO-18-559) |
| **cryptinv catches it** | 🟧 expired and 🟨 expiring (≤ 30 days) certificates everywhere, including imported ACM certificates AWS won't renew |
| **Break the chain** | Automated renewal (ACME, cert-manager, ACM-issued certs), expiry alerts, an owner for every certificate |
