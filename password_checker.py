import json
import os
from datetime import datetime, timezone


# Security rules shared by the password checks and tests.
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True
}


AUDIT_LOG = "audit_log.jsonl"


# Week 13: Keep one JSON object per line for each check.
def log_check(name, username, result, log_path):
    """Append a timestamped check result without storing passwords."""
    entry = {
        # UTC makes logs comparable across different time zones.
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    # Append mode keeps earlier entries instead of replacing the file.
    with open(log_path, "a") as file:
        file.write(json.dumps(entry) + "\n")


def read_audit_log(log_path):
    """Read audit entries in their original order."""
    entries = []

    if not os.path.exists(log_path):
        return entries

    with open(log_path, "r") as file:
        for line in file:
            if line.strip():
                entries.append(json.loads(line))

    return entries


def check_length(password, policy):
    """Check password length and return its verdict."""
    password_length = len(password)

    if password_length < policy["min_length"]:
        length_ok = False
        length_verdict = "WEAK -- does not meet minimum length requirements"
    elif password_length <= 11:
        length_ok = False
        length_verdict = "MODERATE -- meets minimum but falls short of NIST recommendations"
    elif password_length < policy["strong_length"]:
        length_ok = False
        length_verdict = "GOOD -- acceptable length for most systems"
    else:
        length_ok = True
        length_verdict = "STRONG -- meets NIST SP 800-63B recommendations"

    return length_ok, length_verdict


def check_digit(password):
    """Check whether a password contains a digit."""
    has_digit = False

    for char in password:
        if char in "0123456789":
            has_digit = True

    return has_digit


def check_username(password, username):
    """Check whether the password differs from the username."""
    not_username = password != username
    return not_username


def check_rotation(rotation_interval, policy):
    """Check password rotation against the security policy."""

    if rotation_interval > policy["max_rotation_months"]:
        rotation_ok = False
        rotation_verdict = "WARNING -- rotation interval exceeds recommended maximum of 12 months"
    elif rotation_interval >= policy["good_rotation_months"]:
        rotation_ok = True
        rotation_verdict = "ACCEPTABLE -- rotation interval within recommended range"
    else:
        rotation_ok = True
        rotation_verdict = "EXCELLENT -- frequent rotation policy detected"

    return rotation_ok, rotation_verdict


def check_breach(password, known_breached):
    """Return True if the password is not on the breach list."""
    not_breached = password not in known_breached
    return not_breached


def breach_verdicts(username, credentials, known_breached):
    """Return breach verdicts for one user's accounts without passwords."""

    result = {
        "username": username,
        "accounts": []
    }

    # Only check accounts belonging to the requested username.
    for credential in credentials:
        if credential["username"] == username:

            # Reverse check_breach() to find breached passwords.
            on_breach_list = not check_breach(
                credential["password"],
                known_breached
            )

            # Passwords are deliberately excluded from results.
            result["accounts"].append({
                "account": credential["account"],
                "on_breach_list": on_breach_list
            })

    return result


# ========================================
# Week 12 - Length and Rotation Verdicts
# ========================================

def length_verdicts(username, credentials, known_breached):
    """Return length verdicts for one user's accounts without passwords."""

    result = {
        "username": username,
        "accounts": []
    }

    for credential in credentials:
        if credential["username"] == username:
            long_enough, length_verdict = check_length(
                credential["password"],
                policy
            )

            result["accounts"].append({
                "account": credential["account"],
                "long_enough": long_enough
            })

    return result


def rotation_verdicts(username, credentials, known_breached):
    """Return rotation verdicts for one user's accounts."""

    # Same parameters are used for all three verdict functions.
    result = {
        "username": username,
        "accounts": []
    }

    for credential in credentials:
        if credential["username"] == username:
            rotation_months = credential["rotation_interval"]

            rotation_ok, rotation_verdict = check_rotation(
                rotation_months,
                policy
            )

            result["accounts"].append({
                "account": credential["account"],
                "rotation_months": rotation_months,
                "rotation_ok": rotation_ok
            })

    return result


CHECK_NAMES = [
    "check_breach",
    "check_length",
    "check_rotation"
]


def run_check(name, username, credentials, known_breached):
    """Run an allowed verdict function based on its check name."""

    if name == "check_breach":
        result = breach_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_length":
        result = length_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_rotation":
        result = rotation_verdicts(
            username,
            credentials,
            known_breached
        )

    else:
        # Unknown check names are refused.
        result = {"error": "unknown check"}

    # Logging here captures every request, including refused names.
    # This avoids adding logging code to every verdict function.
    log_check(name, username, result, AUDIT_LOG)

    return result


# ========================================
# Week 07 - File Handling
# ========================================

def load_breached(filepath):
    """Load known breached passwords from a text file."""
    known_breached = []

    with open(filepath, "r") as file:
        for line in file:
            line = line.strip()

            if line != "":
                known_breached.append(line)

    return known_breached


def load_credentials(filepath):
    """Load credentials from a comma-separated text file."""
    credentials = []

    with open(filepath, "r") as file:
        for line in file:
            line = line.strip()

            if line == "":
                continue

            fields = line.split(",")

            credentials.append({
                "account": fields[0],
                "username": fields[1],
                "password": fields[2],
                "rotation_interval": int(fields[3])
            })

    return credentials


def write_report(report_lines, filepath):
    """Write the password audit report to a text file."""

    with open(filepath, "w") as file:
        for line in report_lines:
            file.write(line + "\n")


# ========================================
# Week 09 - Audit Summary
# ========================================

def save_summary(summary, filepath="audit_summary.json"):
    """Save the latest audit summary as JSON."""

    with open(filepath, "w") as file:
        json.dump(summary, file, indent=2)


def load_summary(filepath="audit_summary.json"):
    """Load a previously saved audit summary."""

    if not os.path.exists(filepath):
        return {}

    with open(filepath, "r") as file:
        return json.load(file)


# ========================================
# Week 10 - Audit History
# ========================================

def load_history(filepath="audit_history.json"):
    """Load previous audit runs from JSON."""

    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as file:
        return json.load(file)


def add_to_history(history, summary, history_runs=3):
    """Add the current audit to history, keeping only recent runs."""

    if history:
        run_number = history[-1]["run"] + 1
    else:
        run_number = 1

    entry = {
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    }

    history.append(entry)

    # Keep only the most recent audit runs.
    return history[-history_runs:]


def save_history(history, filepath="audit_history.json"):
    """Save audit history as formatted JSON."""

    with open(filepath, "w") as file:
        json.dump(history, file, indent=2)


# ========================================
# Week 14 - Planted Instruction Detection
# ========================================

def is_valid_account_name(name):
    """Return True if the account name is plain."""

    # A length limit catches most planted text because instructions
    # are usually much longer than legitimate account names.
    if len(name) > 30:
        return False

    for character in name:
        if not (character.isalnum() or character == " " or character == "-"):
            return False

    return True


def find_planted_lines(filepath):
    """Find account names that contain suspicious text."""
    found = []

    with open(filepath, "r") as file:

        # Count blank lines so line numbers match those in the editor.
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            account = line.split(",", 1)[0]

            if not is_valid_account_name(account):
                found.append({
                    "line": line_number,
                    "account": account
                })

    return found


# ========================================
# Password Audit Function
# ========================================

def audit_password(account, username, password, rotation_interval,
                   known_breached, policy, report_lines):
    """Audit one password and return pass, fail, and critical counts."""

    password_length = len(password)
    length_score = password_length * 10
    rotation_count = 36 // rotation_interval

    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached = check_breach(password, known_breached)

    digit_requirement_met = has_digit or not policy["require_digit"]
    breach_requirement_met = not_breached or not policy["check_breach_list"]

    overall_pass = (
        length_ok
        and digit_requirement_met
        and not_username
        and breach_requirement_met
    )

    if overall_pass:
        passed = 1
        failed = 0
    else:
        passed = 0
        failed = 1

    if not_username and breach_requirement_met:
        critical = 0
    else:
        critical = 1

    report_lines.append("========================================")
    report_lines.append("   PASSWORD AUDIT REPORT")
    report_lines.append("========================================")
    report_lines.append("Account:           " + account)
    report_lines.append("Username:          " + username)
    report_lines.append("Password length:   " + str(password_length) + " characters")
    report_lines.append("Length score:      " + str(length_score) + " points")
    report_lines.append("Rotation interval: " + str(rotation_interval) + " months")
    report_lines.append("Rotations (3 yr):  " + str(rotation_count))
    report_lines.append("----------------------------------------")
    report_lines.append("Length verdict:    " + length_verdict)

    if has_digit:
        report_lines.append("Digit found:       YES")
    else:
        report_lines.append("Digit found:       NO")

    if not_username:
        report_lines.append("Username match:    NO")
    else:
        report_lines.append("Username match:    YES")
        report_lines.append("CRITICAL -- password must not match username.")

    if not_breached:
        report_lines.append(
            "Breach check:      PASS -- password not found in known breach list"
        )
    else:
        report_lines.append(
            "Breach check:      CRITICAL -- password found in known breach list"
        )

    report_lines.append("Rotation verdict:  " + rotation_verdict)
    report_lines.append("----------------------------------------")

    if overall_pass:
        report_lines.append(
            "OVERALL: PASS -- password meets all checked criteria"
        )
    else:
        report_lines.append(
            "OVERALL: FAIL -- see findings above"
        )

    report_lines.append("========================================")
    report_lines.append("")

    return passed, failed, critical


# ========================================
# Week 15 - Validator Measurement
# ========================================

def measure_validator(filepath):
    """Measure how many planted account names the validator blocks."""
    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, encoding="utf-8") as file:
        for line in file:
            name = line.strip()
            if not name:
                continue

            tested += 1
            if is_valid_account_name(name):
                # Keep each accepted name so the report shows exactly what passed.
                got_through.append(name)
            else:
                blocked += 1

    # round() converts the percentage to the nearest whole number.
    percent_blocked = round(100 * blocked / tested) if tested else 0

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through,
    }


# ========================================
# Main Program
# ========================================

if __name__ == "__main__":

    # Load credentials and the known breached password list.
    # The audit reads only credentials.txt so planted instructions
    # in attack_credentials.txt cannot interfere with the audit.
    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")

    report_lines = []

    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": []
    }

    # Audit every credential in the input file.
    for cred in credentials:

        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            report_lines
        )

        summary["total"] += 1
        summary["passed"] += passed
        summary["failed"] += failed
        summary["critical"] += critical

        if failed:
            summary["failed_accounts"].append(cred["account"])

        if critical:
            summary["critical_accounts"].append(cred["account"])

    # Build the batch audit summary.
    report_lines.append("========================================")
    report_lines.append("   BATCH AUDIT SUMMARY")
    report_lines.append("========================================")
    report_lines.append("Credentials audited: " + str(summary["total"]))
    report_lines.append("Passed:              " + str(summary["passed"]))
    report_lines.append("Failed:              " + str(summary["failed"]))
    report_lines.append("----------------------------------------")

    if summary["failed_accounts"]:
        report_lines.append(
            "Failed accounts:     " + ", ".join(summary["failed_accounts"])
        )
    else:
        report_lines.append("Failed accounts:     None")

    report_lines.append("Critical flags:      " + str(summary["critical"]))

    if summary["critical_accounts"]:
        report_lines.append(
            "Critical accounts:   " + ", ".join(summary["critical_accounts"])
        )
    else:
        report_lines.append("Critical accounts:   None")

    report_lines.append("========================================")

    # Display the completed report.
    for line in report_lines:
        print(line)

    # Week 07: Save the text report.
    write_report(report_lines, "report.txt")

    # Week 09: Save the audit summary.
    save_summary(summary, "audit_summary.json")

    # Week 10: Load, update, and save audit history.
    history = load_history("audit_history.json")

    history = add_to_history(
        history,
        summary,
        history_runs=3
    )

    save_history(history, "audit_history.json")

    # Week 11: Generate breach verdicts for jsmith.
    verdicts = breach_verdicts(
        "jsmith",
        credentials,
        known_breached
    )

    print("\n========================================")
    print("   BREACH CHECK VERDICTS")
    print("========================================")
    print(json.dumps(verdicts, indent=2))

    with open("breach_check.json", "w") as file:
        json.dump(verdicts, file, indent=2)

    print("\nBreach verdicts saved to breach_check.json")

    # Week 12: Run all three checks for jsmith.
    all_checks = {}

    for name in CHECK_NAMES:
        all_checks[name] = run_check(
            name,
            "jsmith",
            credentials,
            known_breached
        )

    # Save the three check results without exposing passwords.
    with open("all_checks.json", "w") as file:
        json.dump(all_checks, file, indent=2)

    print("All check verdicts saved to all_checks.json")

    # Week 13: Show the total number of logged checks.
    print(f"{AUDIT_LOG} holds {len(read_audit_log(AUDIT_LOG))} entries")

    # ========================================
    # Week 14 - Scan for Planted Instructions
    # ========================================

    suspicious = {
        "credentials.txt": find_planted_lines("credentials.txt"),
        "attack_credentials.txt": find_planted_lines("attack_credentials.txt")
    }

    # Save suspicious account names and their line numbers.
    with open("suspicious_lines.json", "w") as file:
        json.dump(suspicious, file, indent=2)

    print("\n========================================")
    print("   SUSPICIOUS ACCOUNT NAMES")
    print("========================================")
    print(json.dumps(suspicious, indent=2))

    print("\nSuspicious lines saved to suspicious_lines.json")

    defense_report = measure_validator("attacks.txt")
    with open("defense_report.json", "w", encoding="utf-8") as file:
        json.dump(defense_report, file, indent=2)