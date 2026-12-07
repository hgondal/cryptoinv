# cryptinv: cryptographic inventory and CBOM builder

`cryptinv` finds where and how an organization uses cryptography and produces a
**Cryptographic Bill of Materials (CBOM)**. It rates every finding on two axes:

* **Classical strength:** `strong` / `acceptable` / `deprecated` / `broken`, with a severity.
* **Post-quantum readiness:** whether the asset falls to a quantum computer (RSA, DH,
  DSA, ECC and EdDSA all do). This is what you need to plan migrations under
  NIST IR 8547 (deprecate by 2030, disallow by 2035) and NSA CNSA 2.0.

> 📘 **[Visual guide](docs/README.md)**: diagrams of how it works, the [virtual test lab](docs/test-lab.md),
> an [issue catalog](docs/issue-catalog.md) (issue → detection → fix → impact if exploited → attacker
> tools) and step-by-step [attack flows](docs/attack-flows.md).

## What it scans

| Scanner | Finds |
|---|---|
| `source` | Crypto API and algorithm use in ~40 languages and file types (MD5, SHA-1, DES/3DES, RC4, ECB mode, RSA key sizes, ECC curves, ML-KEM/ML-DSA, KDFs, hard-coded TLS versions, **disabled certificate verification**), plus crypto libraries in imports and dependency manifests |
| `certs` | X.509 certificates (PEM/DER, also PEM blocks embedded in YAML, JSON or env files), private and public keys, CSRs, DH params, OpenSSH keys, `authorized_keys`/`known_hosts`, PKCS#12 and Java keystores. Flags expired or expiring certs, weak keys, SHA-1 signatures and **unencrypted private keys** |
| `config` | `sshd_config`/`ssh_config` (ciphers, MACs, KEX including `sntrup761`/`mlkem768x25519` hybrids, host keys), nginx, Apache, HAProxy, `openssl.cnf`, Postfix, Dovecot, `java.security` |
| `--aws` / `--azure-vault` / `--gcp-project` | **Cloud key management:** AWS KMS keys, ACM certificates and load-balancer TLS policies (including the post-quantum `-PQ-` policies); Azure Key Vault / Managed HSM keys and certificates; Google Cloud KMS keys. Reports the algorithm, key size, HSM or software protection, rotation, and post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, X-Wing) |
| `--tls` | Live endpoints: accepted TLS versions, negotiated and optionally all cipher suites, the leaf certificate with trust-chain validation, and **hybrid PQ key exchange** (`X25519MLKEM768`, via OpenSSL 3.5+) |

## Install and run

```bash
pip install -e .            # needs Python 3.10+, cryptography>=42
cryptinv /srv/repos /etc -o reports/
cryptinv --tls-file targets.txt --enumerate-ciphers -o reports/
cryptinv . --fail-on high --format json   # CI gate: exit 1 on high/critical
```

### Cloud key management

```bash
pip install -e '.[cloud]'        # or just [aws], [azure], [gcp]
cryptinv --aws --aws-all-regions -o reports/
cryptinv --azure-vault prod-kv --azure-vault https://hsm1.managedhsm.azure.net -o reports/
cryptinv --gcp-project my-prod --gcp-project my-data -o reports/
cryptinv /srv/app --aws --gcp-project my-prod -o reports/   # combine with any other scanner
```

All calls are read-only metadata calls; no key material is ever read. Credentials come from each
SDK's standard chain (AWS profiles/roles, `DefaultAzureCredential`, Google Application Default
Credentials). Minimum access:

| Cloud | Access needed |
|---|---|
| AWS | `kms:ListKeys`, `kms:ListAliases`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `acm:ListCertificates`, `acm:DescribeCertificate`, `acm:GetCertificate`, `elasticloadbalancing:Describe*`, plus `ec2:DescribeRegions` for `--aws-all-regions` |
| Azure | Key Vault RBAC: *Key Vault Reader* + *Key Vault Crypto User* + *Key Vault Certificate User* (or list/get access policies) |
| Google Cloud | `roles/cloudkms.viewer` on each project |

If a region, vault or project can't be read, it appears in the report as **"not inventoried"**
with the error, rather than being silently skipped. That way the inventory shows its own gaps.

Outputs (`-f json,md,cdx,csv`):

* `cryptinv.json`: every finding with evidence, location, assessment and details
* `cbom.cdx.json`: **CycloneDX 1.6 CBOM** (`cryptographic-asset` components, de-duplicated, with occurrences)
* `cryptinv-report.md`: report for humans (summary, action list, certificate table, PQ notes)
* `cryptinv.csv`: for spreadsheets and ticketing imports

Useful flags: `--exclude GLOB`, `--min-severity medium`, `--baseline old/cryptinv.json`
(only *new* findings, for CI), `--pkcs12-password`, `--scanners source,certs`,
`--no-pq-probe`, `--openssl /opt/openssl-3.5/bin/openssl`.

Try the demo: `python examples/make_demo_keys.py && cryptinv examples/demo -o examples/demo-output`
(the script generates throwaway certificates and keys, which are kept out of git).

## Rolling out across an environment

1. **Code:** run in CI on each repo (`--fail-on high --baseline`) and publish `cbom.cdx.json`
   as a build artifact next to your SBOM.
2. **Hosts:** run it read-only on servers (or golden images and container filesystems) against `/etc`,
   `/opt` and app directories. Collect the JSON centrally.
3. **Network:** feed the TLS scanner a target list from your asset inventory or load balancers.
   Only scan systems you are authorized to assess.
4. **Aggregate:** every finding has a stable `id` and `asset_key`, so you can merge the JSON into one
   dataset and track the trend over time.

## Limitations

* The source scanner uses patterns, not data flow. It reports *mentions*, and `confidence` marks the
  noisier rules. Review findings before you act on them. It also can't see algorithms picked at runtime
  from configuration.
* TLS: if a legacy protocol isn't reported, that may mean the *client's* OpenSSL couldn't offer it.
  Python can't report the negotiated TLS 1.3 group, so PQ detection needs the `openssl` 3.5+ CLI.
* Password-protected keystores are listed but not opened unless you supply passwords.
* Cloud: Azure vaults must be listed explicitly (no subscription-wide discovery yet). AWS covers KMS,
  ACM and ELBv2, but not CloudFront, API Gateway or CloudHSM clusters directly.
* No coverage yet for on-prem HSMs, databases (TDE) or binaries. See ideas below.

## Ideas for next steps

Azure subscription-wide vault discovery · CloudFront/API Gateway TLS policies · binary analysis (linked OpenSSL versions and symbols) ·
JKS parsing · SSH endpoint probing · Kubernetes Secrets/cert-manager · web dashboard ·
custom org policy file (YAML) to override `policy.RULES`.

## Tests

```bash
pip install -e '.[test,cloud]' && pytest -q
```
