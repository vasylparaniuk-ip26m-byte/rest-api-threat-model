import json
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_FILE = BASE_DIR / "threat-model.json"
CONTRACT_FILE = BASE_DIR / "security-contract.yml"

VALID_STRIDE = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege"
}

REQUIRED_CONTRACT_ITEMS = [
    "transport: HTTPS",
    "authentication: required",
    "authorization: RBAC",
    "input_validation: enabled",
    "sql_queries: parameterized",
    "rate_limit: enabled",
    "audit_logging: enabled",
    "least_privilege: enabled",
    "sensitive_data_encryption: enabled"
]

errors = []
warnings = []

def error(message):
    errors.append(message)
    print(f"[ERROR] {message}")

def main():
    print("=== Threat Model Security Gate ===")

    if not MODEL_FILE.exists():
        error("Threat model JSON file not found.")
        return finish()

    if not CONTRACT_FILE.exists():
        error("Security contract file not found.")
        return finish()

    try:
        data = json.loads(MODEL_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        error(f"Invalid threat model JSON: {exc}")
        return finish()

    threats = data.get("threats")

    if not isinstance(threats, list) or not threats:
        error("Threat list is missing or empty.")
        return finish()

    identifiers = set()

    for threat in threats:
        threat_id = threat.get("id", "<unknown>")

        if threat_id in identifiers:
            error(f"{threat_id}: duplicate threat identifier.")
        identifiers.add(threat_id)

        if threat.get("stride") not in VALID_STRIDE:
            error(f"{threat_id}: invalid STRIDE category.")

        scores = threat.get("dread", [])

        if not isinstance(scores, list) or len(scores) != 5:
            error(f"{threat_id}: DREAD must contain five scores.")
            continue

        if any(
            not isinstance(score, (int, float))
            or isinstance(score, bool)
            or score < 0
            or score > 10
            for score in scores
        ):
            error(f"{threat_id}: DREAD scores must be between 0 and 10.")
            continue

        calculated = round(sum(scores) / 5, 1)

        if threat.get("average") != calculated:
            error(
                f"{threat_id}: incorrect average. "
                f"Expected {calculated}, got {threat.get('average')}."
            )

        expected_risk = (
            "High" if calculated >= 7.5
            else "Medium" if calculated >= 6.0
            else "Low"
        )

        if threat.get("risk") != expected_risk:
            error(
                f"{threat_id}: incorrect risk level. "
                f"Expected {expected_risk}."
            )

        mitigations = threat.get("mitigations", [])

        if not isinstance(mitigations, list) or not mitigations:
            error(f"{threat_id}: mitigation measures are missing.")
        elif calculated >= 7.5 and not all(
            isinstance(item, str) and item.strip()
            for item in mitigations
        ):
            error(f"{threat_id}: high-risk threat has invalid mitigations.")

    contract = CONTRACT_FILE.read_text(encoding="utf-8")

    for item in REQUIRED_CONTRACT_ITEMS:
        if item not in contract:
            error(f"Security contract is missing: {item}")

    print(f"Threats checked: {len(threats)}")
    print(f"Unique identifiers: {len(identifiers)}")

    return finish()

def finish():
    if errors:
        print(f"\nSECURITY GATE: FAILED ({len(errors)} errors)")
        return 1

    print("\nSECURITY GATE: PASSED")
    print("Threat model and security contract are valid.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
