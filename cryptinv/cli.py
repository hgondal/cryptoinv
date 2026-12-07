from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, report
from .policy import SEVERITY_ORDER
from .scanners import certs, config, source, tls

ALL_FS_SCANNERS = ["source", "certs", "config"]
FORMATS = {"json": ("cryptinv.json", None), "csv": ("cryptinv.csv", None),
           "cdx": ("cbom.cdx.json", None), "md": ("cryptinv-report.md", None)}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cryptinv",
        description="Build a cryptographic inventory (CBOM) from source code, files, configs and TLS endpoints.")
    p.add_argument("paths", nargs="*", help="Directories/files to scan (source, certs/keys, configs).")
    p.add_argument("--scanners", default=",".join(ALL_FS_SCANNERS),
                   help=f"Filesystem scanners to run (comma list of {','.join(ALL_FS_SCANNERS)}).")
    p.add_argument("--exclude", action="append", default=[], help="Glob of dir/file names to skip (repeatable).")
    p.add_argument("--pkcs12-password", action="append", default=[],
                   help="Password to try on .p12/.pfx keystores (repeatable).")
    g = p.add_argument_group("TLS endpoints (only scan systems you are authorized to assess)")
    g.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="TLS endpoint (repeatable).")
    g.add_argument("--tls-file", help="File with one HOST[:PORT] per line.")
    g.add_argument("--enumerate-ciphers", action="store_true", help="Enumerate every accepted TLS<=1.2 suite (slower).")
    g.add_argument("--no-pq-probe", action="store_true", help="Skip hybrid ML-KEM probing.")
    g.add_argument("--openssl", default="openssl", help="openssl binary (>=3.5 needed for PQ probe).")
    g.add_argument("--timeout", type=float, default=5.0)
    c = p.add_argument_group("cloud key management (read-only API calls)")
    c.add_argument("--aws", action="store_true", help="Inventory AWS KMS keys, ACM certificates, ELB TLS policies.")
    c.add_argument("--aws-region", action="append", default=[], help="AWS region (repeatable; default: profile's).")
    c.add_argument("--aws-all-regions", action="store_true", help="Scan every enabled AWS region.")
    c.add_argument("--aws-profile", help="AWS named profile.")
    c.add_argument("--aws-services", default="kms,acm,elbv2", help="Comma list of kms,acm,elbv2.")
    c.add_argument("--azure-vault", action="append", default=[], metavar="NAME|URL",
                   help="Azure Key Vault / Managed HSM to inventory (repeatable).")
    c.add_argument("--gcp-project", action="append", default=[], help="Google Cloud project (repeatable).")
    c.add_argument("--gcp-location", action="append", default=[],
                   help="Cloud KMS location (repeatable; default: discover all).")
    o = p.add_argument_group("output")
    o.add_argument("-o", "--out-dir", default=".", help="Directory for report files (default: .)")
    o.add_argument("-f", "--format", default="json,md,cdx,csv",
                   help="Comma list of: json, csv, cdx (CycloneDX 1.6 CBOM), md. Use 'none' for console only.")
    o.add_argument("--min-severity", choices=SEVERITY_ORDER, default="info",
                   help="Drop findings below this severity from reports.")
    o.add_argument("--baseline", help="Previous cryptinv.json; findings with matching ids are suppressed.")
    o.add_argument("--fail-on", choices=SEVERITY_ORDER, help="Exit 1 if any finding is at/above this severity (CI).")
    o.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--version", action="version", version=f"cryptinv {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = list(args.tls)
    if args.tls_file:
        targets += [l.strip() for l in Path(args.tls_file).read_text().splitlines()
                    if l.strip() and not l.lstrip().startswith("#")]
    cloud = args.aws or args.azure_vault or args.gcp_project
    if not args.paths and not targets and not cloud:
        build_parser().error("give at least one path, --tls target, or cloud option (--aws/--azure-vault/--gcp-project)")

    scanners = {s.strip() for s in args.scanners.split(",") if s.strip()}
    unknown = scanners - set(ALL_FS_SCANNERS)
    if unknown:
        build_parser().error(f"unknown scanner(s): {', '.join(sorted(unknown))}")
    for path in args.paths:
        if not Path(path).exists():
            build_parser().error(f"path not found: {path}")

    findings = []
    log = (lambda *a: None) if args.quiet else (lambda *a: print(*a, file=sys.stderr))
    if args.paths:
        if "source" in scanners:
            log("[*] scanning source code & manifests ...")
            findings += source.scan(args.paths, args.exclude,
                                    config.is_config_file if "config" in scanners else None)
        if "certs" in scanners:
            log("[*] scanning certificates, keys & keystores ...")
            findings += certs.scan(args.paths, args.exclude, args.pkcs12_password)
        if "config" in scanners:
            log("[*] scanning configuration files ...")
            findings += config.scan(args.paths, args.exclude)
    if targets:
        log(f"[*] probing {len(targets)} TLS endpoint(s) ...")
        findings += tls.scan(targets, args.timeout, args.enumerate_ciphers, not args.no_pq_probe, args.openssl)

    if cloud:
        from .scanners.cloud import aws, azure, gcp
        from .scanners.cloud.common import MissingSDK
        jobs = []
        if args.aws:
            jobs.append(("AWS", lambda: aws.scan(args.aws_region, args.aws_profile, args.aws_all_regions,
                                                [s.strip() for s in args.aws_services.split(",") if s.strip()])))
        if args.azure_vault:
            jobs.append(("Azure Key Vault", lambda: azure.scan(args.azure_vault)))
        if args.gcp_project:
            jobs.append(("Google Cloud KMS", lambda: gcp.scan(args.gcp_project, args.gcp_location)))
        for label, job in jobs:
            log(f"[*] inventorying {label} ...")
            try:
                findings += job()
            except MissingSDK as e:
                build_parser().error(str(e))

    floor = SEVERITY_ORDER.index(args.min_severity)
    findings = [f for f in findings if SEVERITY_ORDER.index(f.severity or "info") >= floor]
    if args.baseline:
        known = {f["id"] for f in json.loads(Path(args.baseline).read_text()).get("findings", [])}
        before = len(findings)
        findings = [f for f in findings if f.id not in known]
        log(f"[*] baseline suppressed {before - len(findings)} known finding(s)")

    scope = {"paths": args.paths, "tls_targets": targets, "scanners": sorted(scanners) if args.paths else [],
             "aws_regions": (["all"] if args.aws_all_regions else args.aws_region or ["default"]) if args.aws else [],
             "azure_vaults": args.azure_vault, "gcp_projects": args.gcp_project}
    formats = [] if args.format == "none" else [x.strip() for x in args.format.split(",") if x.strip()]
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    writers = {"json": lambda: report.to_json(findings, scope), "csv": lambda: report.to_csv(findings),
               "cdx": lambda: report.to_cyclonedx(findings, scope), "md": lambda: report.to_markdown(findings, scope)}
    for fmt in formats:
        if fmt not in writers:
            build_parser().error(f"unknown format: {fmt}")
        dest = out_dir / FORMATS[fmt][0]
        dest.write_text(writers[fmt]())
        log(f"[+] wrote {dest}")

    if not args.quiet:
        print(report.console_summary(findings))
    if args.fail_on:
        bar = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity or "info") >= bar for f in findings):
            return 1
    return 0
