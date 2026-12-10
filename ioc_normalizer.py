from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

IP = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
SHA256 = re.compile(r'^[a-fA-F0-9]{64}$')

def normalize(values: list[str]) -> list[dict]:
    output, seen = [], set()
    for raw in values:
        value = raw.strip().lower()
        if not value or value in seen:
            continue
        seen.add(value)
        if IP.match(value):
            kind = 'ipv4'
        elif SHA256.match(value):
            kind = 'sha256'
        elif '.' in value and ' ' not in value:
            kind = 'domain_or_hostname'
        else:
            kind = 'unknown'
        output.append({'value': value, 'type': kind, 'fingerprint': hashlib.sha256(value.encode()).hexdigest()[:12]})
    return output

def main() -> None:
    parser = argparse.ArgumentParser(description='Normalize and deduplicate defensive indicators locally.')
    parser.add_argument('file', type=Path, help='Text file with one indicator per line')
    args = parser.parse_args()
    print(json.dumps({'indicators': normalize(args.file.read_text().splitlines())}, indent=2))

if __name__ == '__main__':
    main()
