#!/usr/bin/env python3
import argparse
from pathlib import Path

EXPECTED = 1719
SOURCE_SHA = "697e8f7c362954353ea2275dd1bde907c54d19c7"

def parse(path: Path):
    section = None
    rules = []
    exceptions = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section == "overrides":
            if "=" not in line:
                raise SystemExit(f"invalid override line: {raw}")
            mask, value = [x.strip() for x in line.split("=", 1)]
            if value != "0.0.0.0":
                raise SystemExit(f"mandatory override is not fail-closed: {mask}={value}")
            rules.append(mask)
        elif section == "exceptions":
            exceptions.append(line)
    if len(rules) != EXPECTED:
        raise SystemExit(f"expected {EXPECTED} overrides, found {len(rules)}")
    if exceptions:
        raise SystemExit(f"expected zero exceptions, found {len(exceptions)}")
    if len(set(rules)) != len(rules):
        raise SystemExit("duplicate mandatory masks detected")
    return rules

def c_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

def render(rules):
    body = "\n".join(f"    {c_string(rule)}," for rule in rules)
    return (
        "/* Generated from policy/nanodns4096.ini by tools/generate_dns_policy.py.\n"
        f" * Source: niakw/nanoDNS-Encore @ {SOURCE_SHA}\n"
        " * Do not edit by hand.\n"
        " */\n"
        f"#define SUITE_DNS_MANDATORY_COUNT {len(rules)}u\n"
        "static const char *const suite_dns_mandatory_masks[SUITE_DNS_MANDATORY_COUNT] = {\n"
        f"{body}\n"
        "};\n"
    )

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="policy/nanodns4096.ini")
    parser.add_argument("--output", default="src/generated/dns_mandatory_masks.inc")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = render(parse(Path(args.input)))
    output = Path(args.output)
    if args.check:
        if not output.exists() or output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("generated DNS policy is out of date")
        print("dns policy: OK (1719 mandatory masks)")
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(rendered, encoding="utf-8")

if __name__ == "__main__":
    main()
