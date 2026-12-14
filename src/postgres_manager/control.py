"""Comandos declarativos e administrativos do postgresctl."""

import argparse
import json
import sys
from pathlib import Path

from scripts.pgmanager.contracts import read

from .catalog import Catalog
from .catalog.reconcile import collect, plan


def main(argv):
    parser = argparse.ArgumentParser(prog="postgresctl control", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validation = sub.add_parser("validate-catalog")
    validation.add_argument("catalog", type=Path)
    comparison = sub.add_parser("catalog-plan")
    comparison.add_argument("catalog", type=Path)
    comparison.add_argument("instance")
    comparison.add_argument("--applied", type=Path)
    certificate = sub.add_parser("certificate-status")
    certificate.add_argument("certificate", type=Path)
    certificate.add_argument("ca", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "certificate-status":
            from .security.pki import inspect

            proof = inspect(args.certificate, args.ca)
            print(json.dumps(proof, indent=2, sort_keys=True))
            return 0 if proof["valid_client_chain"] and proof["valid_at_horizon"] else 2
        catalog = Catalog(read(args.catalog, max_bytes=4 * 1024 * 1024))
        if args.command == "validate-catalog":
            report = {"status": "PASS", "instances": len(catalog.items["instances"])}
        else:
            observed = collect(catalog, args.instance, args.instance)
            applied = (
                read(args.applied, max_bytes=4 * 1024 * 1024)["resources"] if args.applied else {}
            )
            report = plan(catalog, args.instance, observed, applied)
        print(json.dumps(report, indent=2, sort_keys=True))
    except (ValueError, RuntimeError, OSError, TypeError, KeyError) as error:
        print(json.dumps({"status": "ERROR", "error": str(error)}), file=sys.stderr)
        return 1
    return 0
