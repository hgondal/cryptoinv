# Issue catalog

Every weakness cryptinv detects gets one card. Each card answers the same questions:

| Field | Question |
|---|---|
| **The issue** | What is wrong, in plain language? |
| **cryptinv looks for** | Which patterns, fields or API values trigger the finding? |
| **cryptinv reports** | Severity · status · quantum safety, plus a real example from the [test lab](test-lab.md) |
| **Recommendation** | What to change it to |
| **If exploited** | What an attacker gains, and what it costs the organization |
| **Attacker tools & techniques** | Publicly known tools, attacks and CVEs |
| **Verify / confirm** | Defender tools to confirm the finding independently |
| **Real-world** | Incidents where this weakness mattered |
| **References** | Standards and advisories |

← [Back to the visual guide](README.md) · [Attack flows](attack-flows.md) · [Test lab](test-lab.md)

> [!IMPORTANT]
> Tools are named for awareness, detection and authorized testing only. Exploiting systems
> without permission is illegal in most jurisdictions.

## At a glance

```mermaid
mindmap
  root((cryptinv<br/>findings))
    Hashing
      MD5 MD4 MD2
      SHA-1
      Weak password hashing
    Symmetric ciphers
      DES
      3DES
      RC4
      64-bit block ciphers
      ECB mode
      Unauthenticated CBC
    Public key
      Small RSA DH DSA
      DSA
      Small curves
      Quantum-vulnerable
    Protocols
      SSLv2 SSLv3
      TLS 1.0 1.1
      NULL EXPORT anon
      Static RSA kex
      ALL cipher string
      SSH-1
      SSH SHA-1
      Java legacy protocols
      No PQ key exchange
    Code
      Cert verification off
    Certs and keys
      Expired
      Expiring
      SHA-1 signed
      Untrusted chain
      Unencrypted private key
      PKCS12 no password
    Cloud
      Rotation disabled
      Software-protected key
      ACM imported cert
      Coverage gap
```

| # | Issue | Severity | Status | Quantum-safe | Scanners |
|---|---|---|---|---|---|
| 1 | [MD5 / MD4 / MD2](#weak-hash) | 🟧 high | broken | ✗ | source |
| 2 | [SHA-1](#sha1) | 🟧 high | broken | ✗ | source, certs, config |
| 3 | [Weak password hashing / PBKDF2](#pbkdf2) | 🟦 low | acceptable | ✓ | source |
| 4 | [DES](#des) | 🟥 critical | broken | ✗ | source, config, tls |
| 5 | [3DES](#3des) | 🟧 high | broken | ✗ | source, config, tls, cloud |
| 6 | [RC4](#rc4) | 🟧 high | broken | ✗ | source, config, tls |
| 7 | [RC2, Blowfish, IDEA, CAST5](#legacy-64bit) | 🟨 medium–🟧 high | deprecated/broken | ✗ | source, config |
| 8 | [ECB mode](#ecb) | 🟧 high | broken | n/a | source |
| 9 | [Unauthenticated CBC/CTR](#cbc-unauth) | 🟦 low | acceptable | ✓ | source, config, tls |
| 10 | [Small RSA / DH / DSA keys](#rsa-small) | 🟥 critical / 🟧 high | broken | ✗ | all |
| 11 | [DSA](#dsa) | 🟨 medium | deprecated | ✗ | source, certs, config |
| 12 | [Curves below 224 bits](#small-curve) | 🟧 high | broken | ✗ | source, certs |
| 13 | [Quantum-vulnerable public-key crypto](#quantum-vulnerable) | 🟦 low | acceptable | ✗ | all |
| 14 | [HMAC-MD5, UMAC-64](#weak-mac) | 🟨 medium | deprecated | – | config, tls |
| 15 | [SSLv2 / SSLv3](#ssl) | 🟥 critical | broken | ✗ | source, config, tls |
| 16 | [TLS 1.0 / 1.1](#tls10-11) | 🟧 high | deprecated | ✗ | source, config, tls, cloud |
| 17 | [NULL, EXPORT, anonymous suites](#null-export-anon) | 🟥 critical / 🟧 high | broken | ✗ | config, tls |
| 18 | [Static RSA key exchange](#static-rsa-kex) | 🟨 medium | deprecated | ✗ | config, tls, cloud |
| 19 | [`ALL` cipher string](#all-ciphers) | 🟨 medium | deprecated | ✗ | config |
| 20 | [SSH protocol 1](#ssh1) | 🟥 critical | broken | ✗ | config |
| 21 | [SSH SHA-1 algorithms](#ssh-sha1) | 🟧 high | broken | ✗ | config |
| 22 | [Java legacy protocols allowed](#java-disabled) | 🟧 high | deprecated | ✗ | config |
| 23 | [No post-quantum key exchange](#no-pq-kex) | 🟨 medium | acceptable | ✗ | tls, cloud |
| 24 | [Certificate verification disabled](#cert-verify-disabled) | 🟧 high | broken | n/a | source |
| 25 | [Expired certificate](#expired-cert) | 🟧 high | broken | – | certs, tls, cloud |
| 26 | [Certificate expiring ≤ 30 days](#expiring-cert) | 🟨 medium | – | – | certs, tls, cloud |
| 27 | [SHA-1 / MD5-signed certificate](#sha1-cert) | 🟧 high | broken | ✗ | certs, tls, cloud |
| 28 | [Untrusted / invalid chain](#untrusted-chain) | 🟧 high | – | – | tls |
| 29 | [Unencrypted private key](#unencrypted-key) | 🟨 medium | – | – | certs |
| 30 | [PKCS#12 without password](#pkcs12-nopass) | 🟨 medium | – | – | certs |
| 31 | [Encrypted key / locked keystore](#encrypted-key) | ⬜ info | unknown | – | certs |
| 32 | [Cloud key rotation disabled](#kms-rotation) | 🟦 low | – | – | cloud |
| 33 | [Software-protected cloud key](#software-key) | 🟦 low | – | – | cloud |
| 34 | [ACM imported certificate](#acm-imported) | 🟨 medium | – | – | cloud |
| 35 | [Coverage gap ("not inventoried")](#scan-error) | ⬜ info | unknown | – | cloud, tls |
| 36 | [Crypto libraries](#libraries) | ⬜ info | – | – | source |
| 37 | [Post-quantum ready](#pq-ready) | ⬜ info | strong | ✓ | all |

---

## Hashing

<a id="weak-hash"></a>
### 🟧 1. MD5 / MD4 / MD2

| | |
|---|---|
| **The issue** | MD5 is broken for collisions: two different inputs with the same hash can be computed in seconds on a laptop. MD4 and MD2 are weaker still. It is also *fast*, which makes it terrible for passwords. |
| **cryptinv looks for** | `md5`/`md4`/`md2` as a token in code (`hashlib.md5`, `DigestUtils.md5Hex`, `createHash('md5')`, `MessageDigest.getInstance("MD5")`); `MD5` as the MAC of a TLS suite; `hmac-md5` in SSH. `!MD5` in cipher strings is treated as an exclusion, not usage. |
| **cryptinv reports** | 🟧 `high · broken · quantum_safe=false`. Lab 1: `app/payments.py:6 → hashlib.md5(user.encode()).hexdigest()` |
| **Recommendation** | SHA-256/SHA-3 for integrity, HMAC-SHA-256 for tokens/MACs, Argon2id/bcrypt/scrypt for passwords. If MD5 is only a non-security checksum (cache key, dedup), document it and use `hashlib.md5(usedforsecurity=False)` so reviewers can tell. |
| **If exploited** | **Forgery:** two documents, binaries or certificates sharing a hash, so a signature on one is valid for the other. **Password exposure:** a stolen MD5 password table is cracked at tens of billions of guesses per second per GPU, so most real passwords fall within hours. **Token prediction** where MD5 is applied to guessable data (user IDs, timestamps). |
| **Attacker tools & techniques** | **hashcat** (mode 0) and **John the Ripper** for password cracking; rainbow tables and online lookup databases for unsalted hashes; **HashClash** (Marc Stevens) for identical- and chosen-prefix collisions; **fastcoll** for quick identical-prefix collisions. |
| **Verify / confirm** | Code review of the call site; `semgrep` crypto rules; `bandit` (B303/B324); CodeQL `py/weak-sensitive-data-hashing`. |
| **Real-world** | 2008 rogue CA certificate forged via MD5 collision (Sotirov, Stevens et al.). **Flame** malware (2012) forged a Microsoft code-signing certificate using an MD5 chosen-prefix collision. LinkedIn 2012 (unsalted SHA-1) and many MD5 password dumps were cracked en masse. |
| **References** | RFC 6151, RFC 9155 · NIST SP 800-131A r2 · CWE-327, CWE-328, CWE-916 |

<a id="sha1"></a>
### 🟧 2. SHA-1

| | |
|---|---|
| **The issue** | SHA-1 collisions are practical: SHAttered (2017) produced an identical-prefix collision, and "SHA-1 is a Shambles" (2020) a chosen-prefix collision for about US $45k of GPU time. Anything that relies on SHA-1 for signatures can be forged. |
| **cryptinv looks for** | `sha1`/`sha-1` tokens in code; certificates whose `signature_hash` is SHA-1; SSH `ssh-rsa` signatures and `diffie-hellman-*-sha1` key exchange; `HMAC-SHA1` suites are rated separately (HMAC-SHA1 is still secure, see [weak MACs](#weak-mac)). |
| **cryptinv reports** | 🟧 `high · broken`. Lab 1: `etc/ssh/sshd_config:5 → HostKeyAlgorithms … ssh-rsa`, `sshd_config:2 → diffie-hellman-group14-sha1` |
| **Recommendation** | SHA-256 or SHA-3 everywhere. For SSH: `rsa-sha2-512`/`rsa-sha2-256`/`ssh-ed25519` host keys and `mlkem768x25519-sha256`/`curve25519-sha256` key exchange. For Git, move to SHA-256 object format where tooling allows. |
| **If exploited** | Forged signatures (PGP keys, certificates, signed documents), colliding files that pass integrity checks, and in SSH a theoretical path to impersonating a host or signer. |
| **Attacker tools & techniques** | Public SHAttered/Shambles collision code and GPU clusters; **hashcat** (mode 100) for SHA-1 password hashes. |
| **Verify / confirm** | `ssh-audit host`, `nmap --script ssh2-enum-algos`, `openssl x509 -noout -text` (Signature Algorithm), `testssl.sh`. |
| **Real-world** | Browsers distrusted SHA-1 TLS certificates in 2017. GnuPG and OpenSSH (8.8, 2021) disabled SHA-1 signatures by default after the Shambles attack. |
| **References** | NIST SP 800-131A r2 (SHA-1 disallowed for signatures) · RFC 9155 · OpenSSH 8.8 release notes · CWE-328 |

<a id="pbkdf2"></a>
### 🟦 3. Weak password hashing / PBKDF2

| | |
|---|---|
| **The issue** | Passwords must be stored with a *slow, salted* function. PBKDF2 is acceptable only with a high iteration count. It is not memory-hard, so GPUs and ASICs attack it efficiently. Plain MD5/SHA-x for passwords is a critical mistake. |
| **cryptinv looks for** | `pbkdf2`, `bcrypt`, `scrypt`, `argon2` tokens. PBKDF2 is flagged for review; bcrypt/scrypt/Argon2 are rated strong. |
| **cryptinv reports** | 🟦 `low · acceptable`. Lab 1: `app/payments.py:15 → pbkdf2_hmac("sha256", pw, salt, 600_000)` |
| **Recommendation** | Argon2id (19 MiB, t=2, p=1 minimum per OWASP), or scrypt/bcrypt (cost ≥ 10). If PBKDF2 is mandatory (FIPS), use ≥ 600,000 iterations with HMAC-SHA-256 and a unique 16-byte salt. |
| **If exploited** | After a database leak, low-iteration PBKDF2 or fast hashes let attackers recover most user passwords, which then fuels credential-stuffing against other sites. |
| **Attacker tools & techniques** | **hashcat** (PBKDF2-HMAC-SHA256 mode 10900, bcrypt 3200), **John the Ripper**, wordlists such as rockyou plus rule sets. |
| **Verify / confirm** | Read the iteration/cost parameter at the call site; benchmark with `hashcat -b -m 10900`. |
| **Real-world** | LastPass 2022 breach: vaults of older accounts with low PBKDF2 iteration counts were at higher cracking risk. |
| **References** | OWASP Password Storage Cheat Sheet · NIST SP 800-63B · CWE-916 |

> [!NOTE]
> cryptinv does **not yet** read the iteration count. Every PBKDF2 use is flagged for manual review.

## Symmetric ciphers

<a id="des"></a>
### 🟥 4. DES

| | |
|---|---|
| **The issue** | 56-bit key. Exhaustive key search has been practical since 1998 and is cheap today. |
| **cryptinv looks for** | `DES` as an upper-case token, `'des'`/`'des-cbc'` string literals, `DES.new`, `DES_ecb_encrypt`, `crypto/des`; DES-based TLS suites; Postfix `tls_ciphers = low`. Words like *description* never match. |
| **cryptinv reports** | 🟥 `critical · broken`. Lab 2: `DES.new(key, DES.MODE_CBC)` |
| **Recommendation** | AES-256-GCM or ChaCha20-Poly1305. Re-encrypt stored data; rotate any key that was ever used with DES. |
| **If exploited** | Complete recovery of plaintext and key from a captured ciphertext; forged encrypted messages. |
| **Attacker tools & techniques** | **hashcat** (mode 14000, DES known-plaintext), FPGA/GPU brute-force rigs; the historic EFF "Deep Crack" machine broke DES in 56 hours in 1998. |
| **Verify / confirm** | Code review; `testssl.sh` / `sslscan` for DES suites on endpoints. |
| **Real-world** | NTLMv1 and legacy Kerberos DES enctypes remain a frequent Active Directory finding in penetration tests. |
| **References** | NIST withdrew FIPS 46-3 in 2005 · SP 800-131A r2 · CWE-327 |

<a id="3des"></a>
### 🟧 5. 3DES (Triple DES / DESede / TDEA)

| | |
|---|---|
| **The issue** | 64-bit block size. After about 2³² blocks (~32 GB) under one key, collisions leak plaintext (Sweet32). NIST disallowed 3DES for encryption after 2023. |
| **cryptinv looks for** | `3des`, `DESede`, `TripleDES`, `DES3`, `des-ede3`; `DES-CBC3-SHA`/`*_3DES_EDE_*` suites; SSH `3des-cbc`. |
| **cryptinv reports** | 🟧 `high · broken`. Lab 1: `Client.java:5 → Cipher.getInstance("DESede/CBC/PKCS5Padding")`, `nginx.conf:6 → DES-CBC3-SHA` |
| **Recommendation** | AES-GCM. Remove 3DES suites from TLS/SSH/VPN configs. |
| **If exploited** | Recovery of repeated secrets (session cookies, auth headers) from long-lived connections; payment/HSM legacy keys becoming non-compliant (PCI). |
| **Attacker tools & techniques** | **Sweet32** (CVE-2016-2183 TLS, CVE-2016-6329 OpenVPN) with a MITM position and JavaScript-driven traffic generation. |
| **Verify / confirm** | `testssl.sh --sweet32`, `nmap --script ssl-enum-ciphers`, `sslscan`. |
| **Real-world** | Adobe 2013 breach: 150M passwords encrypted with 3DES-**ECB** (see [ECB](#ecb)) leaked patterns and allowed mass recovery via password hints. |
| **References** | NIST SP 800-131A r2, SP 800-67 r2 · sweet32.info · CWE-327 |

<a id="rc4"></a>
### 🟧 6. RC4 (ARC4 / ARCFOUR)

| | |
|---|---|
| **The issue** | Statistical biases in the keystream allow plaintext recovery from repeated encryptions of the same secret. Banned in TLS by RFC 7465. |
| **cryptinv looks for** | `rc4`, `arc4`, `arcfour` tokens; `RC4-*` suites; SSH `arcfour*`. |
| **cryptinv reports** | 🟧 `high · broken`. Lab 4: Apache `SSLCipherSuite RC4-SHA` |
| **Recommendation** | AES-GCM / ChaCha20-Poly1305. In Active Directory, disable RC4 Kerberos encryption types and require AES. |
| **If exploited** | Cookie/password recovery from TLS sessions; in Kerberos, RC4-HMAC tickets make **Kerberoasting** much faster to crack. |
| **Attacker tools & techniques** | Bar Mitzvah (CVE-2015-2808), RC4 NOMORE (2015); in Windows domains **Rubeus** / **Impacket GetUserSPNs** to request RC4 service tickets, cracked with **hashcat** mode 13100. |
| **Verify / confirm** | `testssl.sh -4`, `sslscan`; for AD, audit `msDS-SupportedEncryptionTypes` and event ID 4769 ticket encryption types. |
| **Real-world** | RC4 removed from all major browsers in 2016; Microsoft recommends disabling RC4 for Kerberos and has been moving defaults to AES. |
| **References** | RFC 7465 · CVE-2013-2566 · CVE-2015-2808 · CWE-327 |

<a id="legacy-64bit"></a>
### 🟨 7. RC2, Blowfish, IDEA, CAST5 (legacy 64-bit block ciphers)

| | |
|---|---|
| **The issue** | Old designs with 64-bit blocks (Sweet32-class birthday limits). RC2 also has weak key schedules and is commonly used with 40-bit keys in old PKCS#12 files. |
| **cryptinv looks for** | `rc2`, `blowfish`, `cast5`/`cast128`, `IDEA` tokens; SSH `blowfish-cbc`, `cast128-cbc`; `IDEA`/`SEED` suites. |
| **cryptinv reports** | RC2 🟧 `high · broken`; Blowfish/IDEA/CAST5 🟨 `medium · deprecated` |
| **Recommendation** | AES-GCM. Re-export PKCS#12 files with AES-256 + PBKDF2 (`openssl pkcs12 -export … -keypbe AES-256-CBC -certpbe AES-256-CBC`). |
| **If exploited** | Same birthday-bound leakage as 3DES; 40-bit RC2-protected PKCS#12 files are brute-forced quickly to extract the private key. |
| **Attacker tools & techniques** | Sweet32-style collision attacks; **John the Ripper** (`pfx2john`) and **hashcat** for PKCS#12 passwords. |
| **Verify / confirm** | `openssl pkcs12 -info -in file.p12 -noout` shows the PBE algorithms. |
| **Real-world** | Windows exported PFX files historically defaulted to RC2-40 / 3DES protection. |
| **References** | NIST SP 800-131A r2 · RFC 8018 |

<a id="ecb"></a>
### 🟧 8. ECB mode

| | |
|---|---|
| **The issue** | ECB encrypts each block independently, so identical plaintext blocks give identical ciphertext blocks. Structure leaks (the famous "ECB penguin"), and blocks can be cut, reordered and replayed. |
| **cryptinv looks for** | `AES.MODE_ECB`, `modes.ECB(`, `"AES/ECB/…"`, `aes-128-ecb`, `DES/ECB`; Java `Cipher.getInstance("AES")` (or `"DES"`/`"DESede"`) with no mode, which **silently defaults to ECB**. |
| **cryptinv reports** | 🟧 `high · broken`. Lab 1: `app/payments.py:9 → AES.new(key, AES.MODE_ECB).encrypt(pan)` |
| **Recommendation** | AES-GCM (unique 96-bit nonce per message) or AES-GCM-SIV / ChaCha20-Poly1305. For card data, use tokenization or format-preserving encryption (FF1) via an HSM. |
| **If exploited** | Equal card numbers/passwords are visible as equal ciphertexts. Attackers can splice blocks to forge records (e.g. change a role field in an encrypted cookie) or decrypt byte-at-a-time when they control part of the plaintext. |
| **Attacker tools & techniques** | Block-repetition analysis, ECB cut-and-paste, byte-at-a-time decryption oracles; **Burp Suite** Sequencer/Comparer to spot repeating blocks in tokens. |
| **Verify / confirm** | Encrypt two identical 32-byte inputs; identical ciphertext blocks confirm ECB. |
| **Real-world** | Adobe 2013 (3DES-ECB passwords); Zoom 2020 (AES-128-ECB for meeting media, reported by Citizen Lab). |
| **References** | NIST SP 800-38A · CWE-327 |

<a id="cbc-unauth"></a>
### 🟦 9. Unauthenticated CBC / CTR / CFB / OFB

| | |
|---|---|
| **The issue** | These modes provide confidentiality but **no integrity**. Without a MAC (or with MAC-then-encrypt), CBC is vulnerable to padding-oracle attacks, and CTR ciphertexts are trivially bit-flippable. |
| **cryptinv looks for** | `aes-*-cbc`, `AES/CBC/…`, SSH `aes*-cbc`/`aes*-ctr`; TLS suites with CBC (`AES128-SHA`). |
| **cryptinv reports** | 🟦 `low · acceptable`. Lab 1: `sshd_config:3 → aes128-cbc` |
| **Recommendation** | AEAD modes (GCM, ChaCha20-Poly1305). If CBC must stay, use encrypt-then-MAC with constant-time verification. |
| **If exploited** | **Padding oracle**: full decryption of tokens/cookies and forging of new ones without the key. **Bit-flipping**: changing `role=user` to `role=admin` inside encrypted data. |
| **Attacker tools & techniques** | **PadBuster**, `padding-oracle-attacker`, Burp extensions; TLS-level **Lucky Thirteen** (CVE-2013-0169) and **POODLE** (CVE-2014-3566). See the [padding-oracle flow](attack-flows.md#padding-oracle). |
| **Verify / confirm** | Check whether a MAC is computed over the ciphertext before decryption; fuzz padding bytes and watch for different error responses or timings. |
| **Real-world** | ASP.NET padding oracle (MS10-070, 2010) allowed reading `web.config` from many sites. |
| **References** | NIST SP 800-38A/38D · CWE-347, CWE-649 |

## Public-key cryptography

<a id="rsa-small"></a>
### 🟥🟧 10. Small RSA / DH / DSA keys

| | |
|---|---|
| **The issue** | RSA, finite-field DH and DSA below 2048 bits fall short of the NIST minimum. 512-bit is factorable in hours for under $100; 1024-bit is within reach of well-resourced attackers. |
| **cryptinv looks for** | Key sizes from code (`key_size=`, `initialize(N)`, `modulusLength`, `RSA.generate(N)`, `genrsa N`, `-newkey rsa:N`), parsed certificates/keys, DH parameter files, SSH `diffie-hellman-group1-sha1` (1024-bit), cloud key specs. |
| **cryptinv reports** | < 1024 🟥 `critical`; 1024–2047 🟧 `high · broken`. Lab 1: `Client.java:6 → RSA-1024`, `legacy-vpn.crt → RSA-1024`; Lab 7: Azure `noperm` RSA-1024 |
| **Recommendation** | RSA ≥ 3072 (or ECDSA P-256 / Ed25519) now. For DH, use ECDHE / X25519, or ≥ 2048-bit RFC 7919 groups. Long term, see [PQ migration](#quantum-vulnerable). |
| **If exploited** | Private key recovered from the public key: impersonating servers, forging signatures, and decrypting any recorded traffic that used static RSA key exchange. |
| **Attacker tools & techniques** | **CADO-NFS**, **msieve**, **YAFU** (number-field sieve); **RsaCtfTool** for weak/structured keys; **Logjam** (CVE-2015-4000) precomputation on common 512/1024-bit DH groups; **FREAK** (CVE-2015-0204). |
| **Verify / confirm** | `openssl x509 -noout -text`, `openssl rsa -text -noout`, `ssh-keygen -lf key.pub`, `testssl.sh` (server key size, DH group size). |
| **Real-world** | RSA-768 factored in 2009, RSA-250 (829-bit) in 2020. "Factoring as a Service" (2015) factored 512-bit keys in ~4 hours on EC2. Logjam (2015) found 8.4% of the top million HTTPS domains accepted export-grade DH. |
| **References** | NIST SP 800-131A r2, SP 800-57 · CWE-326 |

<a id="dsa"></a>
### 🟨 11. DSA

| | |
|---|---|
| **The issue** | DSA was removed from FIPS 186-5 for new signatures, is usually 1024-bit in practice, and leaks the private key if a nonce is ever reused or biased. |
| **cryptinv looks for** | `dsa` tokens (not matching ECDSA), `ssh-dss`, DSA keys/certificates, `DSS` in TLS suites. |
| **cryptinv reports** | 🟨 `medium · deprecated` (🟧 high if < 2048 bits) |
| **Recommendation** | Ed25519 or ECDSA P-256 now; ML-DSA for long-term signatures. |
| **If exploited** | Key recovery from two signatures sharing a nonce, followed by forged signatures and impersonation. |
| **Attacker tools & techniques** | Lattice attacks on biased nonces (e.g. **lattice-based-cryptanalysis** toolkits), straightforward algebra for repeated nonces. |
| **Verify / confirm** | `ssh-audit`, `openssl x509 -text`. |
| **Real-world** | Sony PS3 (2010): the signing key was recovered because the same ECDSA nonce was reused (the same flaw applies to DSA). OpenSSH disabled `ssh-dss` in 7.0 and removed DSA support in 10.0. |
| **References** | FIPS 186-5 · CWE-323 |

<a id="small-curve"></a>
### 🟧 12. Elliptic curves below 224 bits

| | |
|---|---|
| **The issue** | Curves such as `secp192r1`/P-192 give under 112 bits of security. |
| **cryptinv looks for** | Curve names (`secp192r1`, `prime192v1`, `P-192`) and the curve size of parsed keys. |
| **cryptinv reports** | 🟧 `high · broken` |
| **Recommendation** | P-256, P-384, X25519, Ed25519. |
| **If exploited** | Private-key recovery with Pollard's rho becomes feasible for large adversaries. |
| **Attacker tools & techniques** | Pollard-rho/kangaroo ECDLP solvers on GPU clusters. |
| **Verify / confirm** | `openssl ec -text -noout`, `openssl x509 -text`. |
| **Real-world** | NIST disallowed P-192 for signatures (SP 800-131A). |
| **References** | NIST SP 800-186 · CWE-326 |

<a id="quantum-vulnerable"></a>
### 🟦 13. Quantum-vulnerable public-key crypto (RSA, DH, ECDSA, ECDH, EdDSA, X25519)

| | |
|---|---|
| **The issue** | All of these are secure **today** but are broken by Shor's algorithm on a cryptographically relevant quantum computer (CRQC). Encrypted traffic recorded now can be decrypted later ("harvest now, decrypt later"), and long-lived signatures (firmware, roots of trust) can be forged later. |
| **cryptinv looks for** | Every RSA/DH/ECC/EdDSA occurrence in code, certificates, keys, SSH/TLS configs, endpoints and cloud KMS. |
| **cryptinv reports** | 🟦 `low · acceptable · quantum_safe=false`, with a migration recommendation. Labs 1, 3, 6, 7, 8 (`RSA-2048`, `ECDSA-256`, `ED25519`, `X25519`) |
| **Recommendation** | 1) Enable **hybrid key exchange** now (`X25519MLKEM768` in TLS, `mlkem768x25519-sha256` in SSH). 2) Plan **ML-DSA / SLH-DSA / LMS** for long-lived signatures. 3) Build crypto-agility: algorithms set in config, not code. |
| **If exploited** | Retroactive decryption of every recorded session and stored ciphertext protected by these keys; forged software updates, certificates and documents. |
| **Attacker tools & techniques** | Today: **passive collection** of encrypted traffic for later decryption. In the future: Shor's algorithm on a CRQC. No such machine is publicly known to exist yet. |
| **Verify / confirm** | This report's quantum-vulnerable count; `openssl s_client -groups X25519MLKEM768` (OpenSSL 3.5+); `ssh -Q kex`. |
| **Real-world** | NIST IR 8547: quantum-vulnerable algorithms deprecated by 2030 and disallowed by 2035. NSA CNSA 2.0 sets earlier dates for national-security systems. Chrome, Firefox, Cloudflare, AWS and OpenSSH 10 already default to hybrid ML-KEM. |
| **References** | FIPS 203 / 204 / 205 · NIST IR 8547 · CNSA 2.0 · [HNDL flow](attack-flows.md#harvest-now-decrypt-later) |

<a id="weak-mac"></a>
### 🟨 14. HMAC-MD5, UMAC-64 (weak MACs)

| | |
|---|---|
| **The issue** | HMAC-MD5 is not practically forgeable today but rests on a broken hash and is disallowed by most policies. UMAC-64 has a 64-bit tag, so forgery succeeds with probability 2⁻⁶⁴ per attempt. HMAC-SHA1 is rated 🟦 low (still secure, but legacy). |
| **cryptinv looks for** | SSH `MACs` entries (`hmac-md5*`, `umac-64*`, `hmac-sha1*`); TLS suites ending in `-MD5` or `-SHA`. |
| **cryptinv reports** | 🟨 `medium · deprecated`. Lab 4: `MACs hmac-md5` |
| **Recommendation** | `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, or AEAD ciphers (which need no separate MAC). |
| **If exploited** | Low practical risk on its own; mainly a compliance finding and a signal of an unmaintained configuration. |
| **Attacker tools & techniques** | None practical today. |
| **Verify / confirm** | `ssh-audit`, `nmap --script ssh2-enum-algos`. |
| **Real-world** | Modern OpenSSH no longer offers HMAC-MD5 by default. |
| **References** | RFC 6151 · NIST SP 800-107 r1 |

## Protocols

<a id="ssl"></a>
### 🟥 15. SSLv2 / SSLv3

| | |
|---|---|
| **The issue** | Both are fundamentally broken and prohibited by RFC 6176 / RFC 7568. |
| **cryptinv looks for** | `PROTOCOL_SSLv2/3`, `'SSLv3'`, `VersionSSL30` in code; `ssl_protocols`/`SSLProtocol` lists; live version probes. |
| **cryptinv reports** | 🟥 `critical · broken` |
| **Recommendation** | TLS 1.2 + 1.3 only. |
| **If exploited** | **POODLE** decrypts cookies byte by byte; **DROWN** uses an SSLv2-enabled server sharing an RSA key to decrypt *TLS* sessions to other servers. |
| **Attacker tools & techniques** | POODLE (CVE-2014-3566), DROWN (CVE-2016-0800); MITM tooling such as **bettercap** to force downgrades. |
| **Verify / confirm** | `testssl.sh -p`, `nmap --script ssl-enum-ciphers`, `sslyze`, Qualys SSL Labs. |
| **Real-world** | DROWN affected about a third of HTTPS servers at disclosure in 2016. |
| **References** | RFC 6176 · RFC 7568 · CWE-757 |

<a id="tls10-11"></a>
### 🟧 16. TLS 1.0 / TLS 1.1

| | |
|---|---|
| **The issue** | Deprecated by RFC 8996. They rely on MD5/SHA-1 in the handshake PRF, CBC with predictable IVs (TLS 1.0), and have no AEAD ciphers. Disallowed by PCI DSS since 2018. |
| **cryptinv looks for** | `PROTOCOL_TLSv1`, `TLS1_VERSION`, `VersionTLS10`, `'TLSv1'` in code; `ssl_protocols`, `SSLProtocol`, `MinProtocol`, `ssl-min-ver`, `jdk.tls.disabledAlgorithms`; live probes; ELB SSL policies. |
| **cryptinv reports** | 🟧 `high · deprecated`. Lab 1: `nginx.conf:5`; Lab 2: Go `tls.VersionTLS10`; Lab 6: `ELBSecurityPolicy-2016-08` |
| **Recommendation** | Minimum TLS 1.2, prefer 1.3. On AWS, use `ELBSecurityPolicy-TLS13-1-2-*` (PQ variants preferred). |
| **If exploited** | **BEAST** (CVE-2011-3389) cookie decryption on TLS 1.0 CBC; downgrade attacks against clients without `TLS_FALLBACK_SCSV`; failed compliance audits. |
| **Attacker tools & techniques** | BEAST proof-of-concept, **TLS-Attacker**, MITM downgrade with **bettercap**/**mitmproxy**. |
| **Verify / confirm** | `testssl.sh -p`, `sslscan`, `nmap --script ssl-enum-ciphers`, Qualys SSL Labs. |
| **Real-world** | All major browsers removed TLS 1.0/1.1 in 2020. |
| **References** | RFC 8996 · PCI DSS 4.0 req. 4.2.1 · NIST SP 800-52 r2 |

<a id="null-export-anon"></a>
### 🟥 17. NULL, EXPORT and anonymous cipher suites

| | |
|---|---|
| **The issue** | NULL suites **don't encrypt**. EXPORT suites use 40/56-bit keys or 512-bit RSA/DH. Anonymous (`aNULL`, `ADH`, `AECDH`) suites skip server authentication, so anyone can sit in the middle. |
| **cryptinv looks for** | `NULL`, `eNULL`, `EXP`/`EXPORT`, `ADH`, `AECDH`, `anon` in suite names; Postfix `tls_ciphers = export/null`. Exclusions like `!aNULL` are ignored correctly. |
| **cryptinv reports** | NULL/EXPORT 🟥 `critical`; anonymous 🟧 `high` |
| **Recommendation** | Explicit allow-list of ECDHE + AEAD suites (Mozilla "intermediate" profile). |
| **If exploited** | Plaintext traffic (NULL); key recovery in minutes (**FREAK** CVE-2015-0204, **Logjam** CVE-2015-4000); trivial MITM (anon). |
| **Attacker tools & techniques** | **mitmproxy**, **bettercap**, **Ettercap**, **sslsplit** for anonymous suites; FREAK/Logjam research tooling and **CADO-NFS** for export keys. |
| **Verify / confirm** | `testssl.sh -s`, `nmap --script ssl-enum-ciphers` (grades F for these suites). |
| **Real-world** | FREAK (2015) affected about a third of browser-trusted servers, including government sites. |
| **References** | RFC 7525 / BCP 195 · CWE-319, CWE-327 |

<a id="static-rsa-kex"></a>
### 🟨 18. Static RSA key exchange (no forward secrecy)

| | |
|---|---|
| **The issue** | Suites like `AES128-SHA` / `TLS_RSA_WITH_*` encrypt the session secret directly to the server's long-term RSA key. Anyone who later obtains that key can decrypt **all past recorded sessions**. Removed entirely in TLS 1.3. |
| **cryptinv looks for** | OpenSSL names with no `ECDHE`/`DHE` prefix and IANA `TLS_RSA_WITH_*` names. |
| **cryptinv reports** | 🟨 `medium · deprecated · quantum_safe=false`. Lab 1: `nginx.conf:6 → AES128-SHA` |
| **Recommendation** | ECDHE-only suites; TLS 1.3. |
| **If exploited** | Retroactive decryption after key theft or legal compulsion; **ROBOT** Bleichenbacher-oracle attacks decrypt or sign without the key on vulnerable stacks. |
| **Attacker tools & techniques** | **ROBOT** (2017; e.g. CVE-2017-13099) with `robot-detect` / **TLS-Attacker**; **Wireshark** can decrypt captures once the RSA private key is known. |
| **Verify / confirm** | `testssl.sh -f` (forward secrecy) and `testssl.sh --robot`. |
| **Real-world** | ROBOT affected F5, Citrix, Cisco and others, plus about 27 of the Alexa top 100 sites at disclosure. |
| **References** | RFC 7525 · NIST SP 800-52 r2 · [key-theft flow](attack-flows.md#stolen-private-key) |

<a id="all-ciphers"></a>
### 🟨 19. `ALL` / `COMPLEMENTOFALL` cipher strings

| | |
|---|---|
| **The issue** | Enables every suite the library supports, including weak and anonymous ones unless explicitly excluded. |
| **cryptinv looks for** | `ALL` or `COMPLEMENTOFALL` as a positive token in `ssl_ciphers`, `SSLCipherSuite`, `CipherString`, HAProxy `ciphers`. |
| **cryptinv reports** | 🟨 `medium · deprecated` |
| **Recommendation** | Use an explicit allow-list (Mozilla SSL Configuration Generator). |
| **If exploited** | Opens the door to the weaknesses in cards 4–18, depending on the library build. |
| **Attacker tools & techniques** | Whatever weak suite the server ends up accepting (see those cards). |
| **Verify / confirm** | `openssl ciphers -v 'YOUR-STRING'` shows exactly what the string expands to. |
| **Real-world** | A common finding in inherited load-balancer and appliance configs. |
| **References** | Mozilla Server Side TLS guidelines |

<a id="ssh1"></a>
### 🟥 20. SSH protocol 1

| | |
|---|---|
| **The issue** | SSH-1 has structural flaws (CRC-32 integrity, session-hijack and insertion attacks). It was removed from OpenSSH in 7.6. |
| **cryptinv looks for** | `Protocol 1` or `Protocol 2,1` in `sshd_config`/`ssh_config`. |
| **cryptinv reports** | 🟥 `critical · broken` |
| **Recommendation** | `Protocol 2` only (the default since 2017); upgrade the SSH implementation. |
| **If exploited** | Session hijacking, injection of commands into sessions, MITM. |
| **Attacker tools & techniques** | Historic SSH-1 MITM tools (**Ettercap** SSH-1 downgrade plugin, `sshmitm`). |
| **Verify / confirm** | `ssh -1 host` (should fail), `nmap --script sshv1`. |
| **Real-world** | CRC-32 compensation attack detector vulnerability (CVE-2001-0144) was widely exploited. |
| **References** | OpenSSH 7.6 release notes |

<a id="ssh-sha1"></a>
### 🟧 21. SSH SHA-1 algorithms (`ssh-rsa`, `*-sha1` key exchange)

| | |
|---|---|
| **The issue** | `ssh-rsa` means RSA signatures with SHA-1 (see [SHA-1](#sha1)). `diffie-hellman-group1-sha1` adds a 1024-bit group on top of SHA-1. |
| **cryptinv looks for** | `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `KexAlgorithms` and `CASignatureAlgorithms` entries, mapped through an algorithm table. Lines that *remove* algorithms (`-ssh-rsa`) are ignored. |
| **cryptinv reports** | 🟧 `high · broken`. Lab 1: `sshd_config:2,5`; Lab 4: `diffie-hellman-group1-sha1` → DH-1024 |
| **Recommendation** | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`; `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256`. |
| **If exploited** | Forged host or user signatures via chosen-prefix collisions; Logjam-class attacks on the 1024-bit group. |
| **Attacker tools & techniques** | SHA-1 chosen-prefix collision code; MITM tools such as **ssh-mitm** against clients that ignore host-key changes. |
| **Verify / confirm** | `ssh-audit host` (it flags these in red); `ssh -Q kex`. |
| **Real-world** | OpenSSH 8.8 (2021) disabled `ssh-rsa` by default. |
| **References** | RFC 8332, RFC 9142 · OpenSSH release notes |

<a id="java-disabled"></a>
### 🟧 22. Java: legacy protocols not disabled

| | |
|---|---|
| **The issue** | If `jdk.tls.disabledAlgorithms` in `java.security` omits `SSLv3`, `TLSv1` or `TLSv1.1`, every Java app on that JVM may still negotiate them. |
| **cryptinv looks for** | The `jdk.tls.disabledAlgorithms` entry in `java.security`; each missing legacy protocol is a finding. |
| **cryptinv reports** | 🟧 `high · deprecated` (confidence medium) |
| **Recommendation** | Keep the JDK default list (recent JDKs disable all three) and update old JDKs. |
| **If exploited** | Same as [TLS 1.0/1.1](#tls10-11) and [SSLv3](#ssl), across every Java application on the host. |
| **Attacker tools & techniques** | See those cards. |
| **Verify / confirm** | `java -XshowSettings:security -version`; `testssl.sh` against Java services. |
| **Real-world** | Long-lived appliances often ship old JREs with permissive settings. |
| **References** | Oracle JDK security guides · NIST SP 800-52 r2 |

<a id="no-pq-kex"></a>
### 🟨 23. No post-quantum key exchange on a public endpoint

| | |
|---|---|
| **The issue** | The endpoint only negotiates classical (EC)DHE, so its traffic is exposed to harvest-now-decrypt-later. |
| **cryptinv looks for** | Live TLS: whether a TLS 1.3 handshake offering only `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` succeeds (needs OpenSSL 3.5+), or that TLS 1.3 is missing entirely. AWS ELB: the listener policy has no `-PQ-`. |
| **cryptinv reports** | 🟨 `medium · quantum_safe=false`. Lab 6: listener `:443` on `ELBSecurityPolicy-2016-08` |
| **Recommendation** | OpenSSL 3.5+, BoringSSL, rustls and Go 1.24+ support hybrid ML-KEM. AWS: `ELBSecurityPolicy-TLS13-1-2-PQ-2025-09` (or newer). Cloudflare/CloudFront: enable PQ to origin. |
| **If exploited** | Future decryption of today's recorded traffic. |
| **Attacker tools & techniques** | Passive traffic capture now; a quantum computer later. |
| **Verify / confirm** | `openssl s_client -connect host:443 -groups X25519MLKEM768`; browser DevTools → Security (shows `X25519MLKEM768`). |
| **Real-world** | By 2025 a large and growing share of Cloudflare's TLS traffic used hybrid PQ key exchange. |
| **References** | FIPS 203 · draft-ietf-tls-ecdhe-mlkem · [HNDL flow](attack-flows.md#harvest-now-decrypt-later) |

## Code

<a id="cert-verify-disabled"></a>
### 🟧 24. TLS certificate verification disabled

| | |
|---|---|
| **The issue** | The code turns off checking that the server's certificate is valid and matches the hostname. Encryption without authentication: anyone in the network path can impersonate the server. |
| **cryptinv looks for** | `verify=False`, `CERT_NONE`, `check_hostname = False` (Python); `InsecureSkipVerify: true` (Go); `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` (Node); `CURLOPT_SSL_VERIFYPEER, 0` (C/PHP); `NoopHostnameVerifier`, `ALLOW_ALL_HOSTNAME_VERIFIER` (Java). |
| **cryptinv reports** | 🟧 `high · broken`. Lab 2: Python `requests.get(url, verify=False)`, JS `NODE_TLS_REJECT_UNAUTHORIZED='0'`, Go `InsecureSkipVerify: true` |
| **Recommendation** | Remove the bypass. For internal CAs, trust that CA explicitly (`verify="/path/ca.pem"`, `RootCAs`, a custom trust store). For tests, use a test CA, not a global switch. |
| **If exploited** | Credentials, API tokens, session cookies and data are read or modified in transit; malicious responses (e.g. fake updates) are injected. |
| **Attacker tools & techniques** | **mitmproxy**, **Burp Suite**, **bettercap**, **sslsplit**, **Responder**-style poisoning to get into the path, rogue Wi-Fi access points. See the [MITM flow](attack-flows.md#mitm-cert-verification-disabled). |
| **Verify / confirm** | Point the client at a proxy with an untrusted certificate (e.g. mitmproxy). If it still connects, it's vulnerable. `semgrep`, `bandit` B501, CodeQL `go/disabled-certificate-check`. |
| **Real-world** | "The most dangerous code in the world" (Georgiev et al., 2012) found this flaw across banking SDKs, cloud clients and payment libraries. |
| **References** | CWE-295 · OWASP MASVS-NETWORK |

## Certificates and keys

<a id="expired-cert"></a>
### 🟧 25. Expired certificate

| | |
|---|---|
| **The issue** | The certificate's `notAfter` date has passed. Clients reject it, or worse, users and integrations are told to click through warnings or turn off validation. |
| **cryptinv looks for** | `not_valid_after` of every certificate on disk, in YAML/JSON, in keystores, on live endpoints, in ACM and Azure Key Vault. |
| **cryptinv reports** | 🟧 `high · broken`, with `days_until_expiry` < 0. Lab 1: `legacy-vpn.crt` (expired, plus RSA-1024); Lab 3: `expired.crt` |
| **Recommendation** | Reissue now; automate renewal (ACME / cert-manager / ACM-issued certs); alert at 30/14/7 days; keep an owner for every certificate (this inventory). |
| **If exploited** | Outages; training users to ignore warnings (enabling MITM); security tools that silently stop inspecting traffic. |
| **Attacker tools & techniques** | Indirect: **mitmproxy**/**bettercap** succeed against users or clients conditioned to accept bad certificates. |
| **Verify / confirm** | `openssl x509 -enddate -noout -in cert.pem`; `echo \| openssl s_client -connect host:443 2>/dev/null \| openssl x509 -noout -enddate`. |
| **Real-world** | **Equifax 2017**: an expired certificate on a traffic-inspection device meant the data exfiltration went unnoticed for ~76 days (US GAO-18-559). Expired certificates also caused major outages at Microsoft Teams (2020) and Spotify (2020). |
| **References** | CWE-298 · CA/B Forum Baseline Requirements |

<a id="expiring-cert"></a>
### 🟨 26. Certificate expiring within 30 days

| | |
|---|---|
| **The issue** | An outage is scheduled unless someone renews it. |
| **cryptinv looks for** | `0 ≤ days_until_expiry ≤ 30`. |
| **cryptinv reports** | 🟨 `medium`. Lab 1: `web.crt` (20 days); Lab 6: imported ACM cert (10 days) |
| **Recommendation** | Renew and automate. Note that public TLS certificate lifetimes are shrinking to 47 days by 2029 (CA/B Forum ballot SC-081), so automation is mandatory. |
| **If exploited** | See [expired certificate](#expired-cert). |
| **Attacker tools & techniques** | n/a |
| **Verify / confirm** | Same as card 25. |
| **Real-world** | See card 25. |
| **References** | CA/B Forum SC-081 |

<a id="sha1-cert"></a>
### 🟧 27. SHA-1 / MD5-signed certificate

| | |
|---|---|
| **The issue** | A CA signature over SHA-1 or MD5 can be forged with a chosen-prefix collision, producing a rogue certificate the CA never issued. Self-signed roots are exempt (their own signature is not relied on). |
| **cryptinv looks for** | `signature_hash_algorithm` of every non-self-signed certificate. |
| **cryptinv reports** | 🟧 `high · broken`. Lab 3 (skipped where the crypto library refuses to create SHA-1 signatures) |
| **Recommendation** | Reissue with SHA-256 or stronger; retire internal CAs that still sign with SHA-1. |
| **If exploited** | Rogue certificates for arbitrary domains or code signing. |
| **Attacker tools & techniques** | **HashClash** chosen-prefix collisions (MD5), Shambles (SHA-1). |
| **Verify / confirm** | `openssl x509 -noout -text \| grep "Signature Algorithm"`. |
| **Real-world** | 2008 MD5 rogue CA; Flame (2012). |
| **References** | RFC 9155 · CA/B Forum |

<a id="untrusted-chain"></a>
### 🟧 28. Untrusted or invalid certificate chain (live endpoints)

| | |
|---|---|
| **The issue** | The endpoint's certificate doesn't validate against the system trust store: it's self-signed, issued by an unknown CA, has a hostname mismatch or a missing intermediate. Clients either fail or get configured to skip validation (see card 24). |
| **cryptinv looks for** | A second, *validating* handshake with the system trust store and hostname checking. |
| **cryptinv reports** | 🟧 `high`, with `chain_valid=false` and the exact validation error. Lab 5: the self-signed local server |
| **Recommendation** | Use a publicly trusted cert for public services; for internal ones, distribute the internal CA to clients; always serve the full chain. |
| **If exploited** | Same as [disabled verification](#cert-verify-disabled) for every client that was told to ignore it. |
| **Attacker tools & techniques** | **mitmproxy**, **Burp Suite**, **bettercap**. |
| **Verify / confirm** | `openssl s_client -connect host:443 -servername host -verify_return_error`; Qualys SSL Labs. |
| **Real-world** | Missing intermediates are among the most common causes of mobile-app TLS failures. |
| **References** | CWE-295, CWE-296, CWE-297 |

<a id="unencrypted-key"></a>
### 🟨 29. Unencrypted private key on disk

| | |
|---|---|
| **The issue** | A private key stored in plaintext. Anyone or anything able to read the file (backups, a path-traversal bug, a leaked repo, a container image layer) owns the identity. |
| **cryptinv looks for** | PEM/DER/OpenSSH private keys that load with `password=None`, anywhere on disk, including keys pasted into YAML/JSON/env files. |
| **cryptinv reports** | 🟨 `medium` + key algorithm and size. Lab 1: `certs/web.key`; Lab 3: `weak.key` (also RSA-1024 → 🟧 high) |
| **Recommendation** | Move keys into a KMS/HSM/secret manager (AWS KMS/ACM, Azure Key Vault, GCP KMS, HashiCorp Vault). Otherwise: `chmod 600`, owner-only, encrypted at rest, never in Git or images. **If it was ever committed to Git, revoke and rotate it**: rewriting history isn't enough. |
| **If exploited** | Impersonation of the server/user; decryption of past traffic that used [static RSA](#static-rsa-kex); signing malware or tokens (JWT, SAML) as you; SSH access to every host that trusts the key. |
| **Attacker tools & techniques** | Secret scanners run by attackers on public repos and images: **trufflehog**, **gitleaks**; LFI/path traversal and SSRF to read key files; post-exploitation file looting. See the [key-theft flow](attack-flows.md#stolen-private-key). |
| **Verify / confirm** | `openssl pkey -in key.pem -noout` (no passphrase prompt = unencrypted); `ls -l` for permissions; `gitleaks detect`. |
| **Real-world** | Uber 2016 breach began with AWS credentials found in a private GitHub repository; numerous IoT firmware images have shipped with shared private TLS keys (e.g. the LittleBlackBox database). |
| **References** | CWE-312, CWE-321, CWE-522 · NIST SP 800-57 Pt 1 |

<a id="pkcs12-nopass"></a>
### 🟨 30. PKCS#12 / PFX without a password

| | |
|---|---|
| **The issue** | The keystore opens with no or an empty password, so the private key inside is effectively unencrypted. |
| **cryptinv looks for** | `.p12`/`.pfx` files that open with no password or `""` (plus any `--pkcs12-password` values you supply). |
| **cryptinv reports** | 🟨 `medium` on the contained key and certificates. |
| **Recommendation** | Re-export with a strong password and AES-256 PBE, or move into a KMS/HSM. |
| **If exploited** | Same as [unencrypted private key](#unencrypted-key). |
| **Attacker tools & techniques** | `openssl pkcs12`; **pfx2john** + **John the Ripper**/**hashcat** when there is a weak password. |
| **Verify / confirm** | `openssl pkcs12 -in file.p12 -info -noout -passin pass:` |
| **Real-world** | Code-signing certificates leaked in PFX form have been used to sign malware. |
| **References** | RFC 7292 · CWE-522 |

<a id="encrypted-key"></a>
### ⬜ 31. Encrypted key / locked keystore (inventory)

| | |
|---|---|
| **The issue** | Not a weakness. cryptinv records it so the inventory is complete, but it can't read the algorithm without the passphrase. |
| **cryptinv looks for** | `ENCRYPTED PRIVATE KEY`, `Proc-Type: 4,ENCRYPTED`, passphrase-protected OpenSSH keys, JKS/JCEKS/BKS files. |
| **cryptinv reports** | ⬜ `info · unknown`. Lab 1: `certs/api.key` |
| **Recommendation** | Confirm the passphrase is strong and stored in a secret manager; inventory contents with `keytool -list -v` or `openssl` using the passphrase. |
| **If exploited** | Only if the passphrase is weak: offline cracking (**ssh2john**/**pem2john**, **hashcat** SSH modes 22911–22951). |
| **Attacker tools & techniques** | As above. |
| **Verify / confirm** | `openssl pkey -in key.pem -noout` prompts for a passphrase. |
| **Real-world** | n/a |
| **References** | NIST SP 800-132 |

## Cloud key management

<a id="kms-rotation"></a>
### 🟦 32. Customer-managed key rotation disabled

| | |
|---|---|
| **The issue** | A symmetric KMS key has no automatic rotation, so one key version protects an ever-growing amount of data. KMS keys can't be exported, so the risk is mostly *cryptoperiod and compliance*, but rotation limits the impact if a key version is misused. |
| **cryptinv looks for** | AWS: `GetKeyRotationStatus` on enabled customer-managed symmetric keys. Azure: rotation policy has no `Rotate` action. GCP: `ENCRYPT_DECRYPT` keys with no `rotation_period`. |
| **cryptinv reports** | 🟦 `low`, `rotation_enabled=false`; Markdown shows **no** in the Cloud keys table. Labs 6, 7, 8 |
| **Recommendation** | Enable yearly (or shorter) automatic rotation; AWS: `aws kms enable-key-rotation --key-id …`. |
| **If exploited** | Not directly exploitable. Fails CIS AWS Foundations, PCI DSS 3.6/3.7 and ISO 27001 key-management controls. |
| **Attacker tools & techniques** | n/a for rotation itself. Attackers holding `kms:Decrypt` permissions use **Pacu** or the CLI to decrypt data. That's an IAM problem, so review key policies too. |
| **Verify / confirm** | `aws kms get-key-rotation-status`, **Prowler** (`kms_cmk_rotation_enabled`), **ScoutSuite**, Azure Policy, GCP Security Command Center. |
| **Real-world** | One of the most common CSPM findings in cloud audits. |
| **References** | CIS AWS Foundations Benchmark (KMS rotation) · NIST SP 800-57 · PCI DSS 4.0 req. 3.7 |

<a id="software-key"></a>
### 🟦 33. Software-protected cloud key

| | |
|---|---|
| **The issue** | Azure `RSA`/`EC`/`oct` (non-`-HSM`) keys and GCP `SOFTWARE` protection level keys are protected by software (FIPS 140 Level 1) rather than an HSM (Level 3). AWS KMS keys are always HSM-backed. |
| **cryptinv looks for** | Azure `kty` without `-HSM`; GCP `protection_level == SOFTWARE`. |
| **cryptinv reports** | 🟦 `low` with a recommendation note. Lab 7: `ec-sw`; Lab 8: `legacy` |
| **Recommendation** | Use HSM protection for root, signing and regulated-data keys (Azure Premium / Managed HSM, GCP `HSM`). |
| **If exploited** | Not directly exploitable; affects assurance level, compliance (PCI PIN, eIDAS) and resistance to provider-side compromise. |
| **Attacker tools & techniques** | n/a |
| **Verify / confirm** | `az keyvault key show`, `gcloud kms keys describe`. |
| **Real-world** | n/a |
| **References** | FIPS 140-3 · Azure Key Vault / Cloud KMS security docs |

<a id="acm-imported"></a>
### 🟨 34. ACM imported certificate near expiry

| | |
|---|---|
| **The issue** | ACM renews certificates it issued automatically, but **not imported ones**. These silently expire. |
| **cryptinv looks for** | ACM `Type == IMPORTED` with `days_until_expiry ≤ 30`; all key types are listed, including RSA-1024 and EC (which `ListCertificates` hides by default). |
| **cryptinv reports** | 🟨 `medium` + "ACM will NOT renew it automatically". Lab 6 |
| **Recommendation** | Move to ACM-issued (or ACM Private CA) certificates, or automate re-import; alarm on `DaysToExpiry`. |
| **If exploited** | See [expired certificate](#expired-cert). |
| **Attacker tools & techniques** | n/a |
| **Verify / confirm** | `aws acm describe-certificate --certificate-arn …` (Type, NotAfter); AWS Config rule `acm-certificate-expiration-check`. |
| **Real-world** | A common cause of load-balancer outages. |
| **References** | AWS ACM documentation |

<a id="scan-error"></a>
### ⬜ 35. Coverage gap ("not inventoried")

| | |
|---|---|
| **The issue** | A region, vault, project or endpoint couldn't be read (permission denied, API disabled, network unreachable). An inventory that silently skips these is misleading. |
| **cryptinv looks for** | Any exception from a cloud API, or a failed TLS connection. |
| **cryptinv reports** | ⬜ `info · unknown` as `scan-error` / `unreachable`, with the exact error; summarised as "scopes not inventoried". Lab 6: all-denied session |
| **Recommendation** | Grant the read-only permissions in the [README](../README.md#cloud-key-management) and rescan. |
| **If exploited** | Unknown crypto is unmanaged crypto: weaknesses there stay invisible. |
| **Attacker tools & techniques** | n/a |
| **Verify / confirm** | The `error` field of the finding. |
| **Real-world** | n/a |
| **References** | n/a |

## Inventory-only findings

<a id="libraries"></a>
### ⬜ 36. Crypto libraries

| | |
|---|---|
| **The issue** | Not a weakness by itself, but you need to know which crypto libraries you depend on to patch them (e.g. Heartbleed in OpenSSL) and to plan PQ migration. **pycrypto** is flagged as unmaintained. |
| **cryptinv looks for** | Imports (`hashlib`, `cryptography`, `Crypto`, `javax.crypto`, BouncyCastle, Node `crypto`, Go `crypto/*`, OpenSSL headers, .NET, Rust crates) and manifests (`requirements.txt`, `package.json`, `go.mod`, `pom.xml`, `Cargo.toml`…). |
| **cryptinv reports** | ⬜ `info`, listed in the CBOM as `library` components. Lab 1: 6 libraries |
| **Recommendation** | Track versions in your SBOM; replace `pycrypto` (CVE-2013-7459) with `pycryptodome` or `cryptography`. |
| **If exploited** | Library CVEs: Heartbleed (CVE-2014-0160) leaked private keys from OpenSSL servers. |
| **Attacker tools & techniques** | Public exploits for library CVEs. |
| **Verify / confirm** | `pip-audit`, `npm audit`, `osv-scanner`, Dependabot. |
| **Real-world** | Heartbleed (2014). |
| **References** | CycloneDX CBOM spec |

<a id="pq-ready"></a>
### ⬜ 37. Post-quantum ready (positive finding)

| | |
|---|---|
| **The issue** | None: this is where you want to be. |
| **cryptinv looks for** | `X25519MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519`, ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+, FN-DSA/Falcon, cloud KMS PQ key specs, X-Wing, ELB `-PQ-` policies. |
| **cryptinv reports** | ⬜ `info · strong · quantum_safe=true`; summarised as "PQ-ready assets". Labs 1, 4, 6, 8 |
| **Recommendation** | Prefer hybrid (classical + PQ) during the transition; watch the newer standards (FN-DSA, HQC). |
| **If exploited** | n/a |
| **Attacker tools & techniques** | n/a |
| **Verify / confirm** | `openssl s_client -groups X25519MLKEM768`, `ssh -vv` (shows the negotiated kex). |
| **Real-world** | OpenSSH 10.0 made `mlkem768x25519-sha256` the default (2025). |
| **References** | FIPS 203 / 204 / 205 · NIST IR 8547 |

---

## Blind spots: what cryptinv does not detect (yet)

Being explicit about limits matters as much as the findings themselves.

| Not detected | Why it matters | How to cover it today |
|---|---|---|
| Hard-coded keys, IVs, salts | Anyone with the code has the key | `gitleaks`, `trufflehog`, `semgrep` |
| Nonce/IV reuse in GCM/CTR | Catastrophic: leaks plaintext XOR and the GCM auth key | Code review, `semgrep` |
| Insecure randomness (`Math.random`, `rand()`) for keys/tokens | Predictable secrets | `semgrep`, CodeQL |
| PBKDF2/bcrypt cost parameters | Weak settings look identical | Manual review |
| JWT `alg: none` / algorithm confusion | Token forgery | `jwt_tool`, library config review |
| Crypto inside compiled binaries | Invisible to source scanning | `binwalk`, `strings`, planned binary scanner |
| Database TDE, disk encryption, VPN/IPsec configs | Out of scope so far | Platform-specific audits |
| Algorithms chosen at runtime from config/env | Pattern matching only sees literals | Combine with config + live TLS scans |
