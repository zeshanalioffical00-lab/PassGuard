"""PassGuard | Local password rule checker by Zeshan Ali."""

import getpass
import os
import sys
import unicodedata
import warnings
from pathlib import Path

# Plain output for redirected streams and terminals without ANSI support.
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


class Fore:
    RED = "\033[91m" if COLOR else ""
    GREEN = "\033[92m" if COLOR else ""
    YELLOW = "\033[93m" if COLOR else ""
    CYAN = "\033[96m" if COLOR else ""


def display(message):
    print(message + ("\033[0m" if COLOR else ""))


def load_common_passwords():
    file_path = Path(__file__).with_name("common_passwords.txt")

    try:
        with file_path.open("r", encoding="utf-8") as file:
            passwords = {
                line.strip().casefold()
                for line in file
                if line.strip()
            }

        if not passwords:
            raise ValueError("Password list is empty.")

        return passwords

    except FileNotFoundError:
        raise SystemExit("Error: common_passwords.txt not found.")

    except PermissionError:
        raise SystemExit("Error: Permission denied.")

    except UnicodeDecodeError:
        raise SystemExit("Error: Invalid file encoding.")

    except ValueError:
        raise SystemExit("Error: Password list is empty.")


COMMON_PASSWORDS = load_common_passwords()


def check_length(pw):
    return min(len(pw), 15) * 4


def has_lower(pw):
    return any(c.islower() for c in pw)


def has_upper(pw):
    return any(c.isupper() for c in pw)


def has_digit(pw):
    return any(c.isdigit() for c in pw)


def has_symbol(pw):
    return any(unicodedata.category(c)[0] in "PS" for c in pw)


def repeated_block(pw):
    """Detect two or more exact copies of a shorter block in linear time."""
    return bool(pw) and pw in (pw + pw)[1:-1]


def calculate_score(pw):
    if pw.casefold() in COMMON_PASSWORDS:
        return 0
    score = check_length(pw)

    if has_lower(pw):
        score += 10

    if has_upper(pw):
        score += 10

    if has_digit(pw):
        score += 10

    if has_symbol(pw):
        score += 10
    if len(pw) < 8 or len(set(pw)) < 4 or repeated_block(pw):
        score = min(score, 49)
    return score


def check_strength(score):
    if score < 50:
        return "Weak"
    elif score < 100:
        return "Medium"
    else:
        return "Strong"


def get_suggestions(pw):
    tips = []

    if pw.casefold() in COMMON_PASSWORDS:
        tips.append("Avoid commonly used passwords.")

    if len(pw) < 15:
        tips.append("Use at least 15 characters.")

    if not has_lower(pw):
        tips.append("Add at least one lowercase letter.")

    if not has_upper(pw):
        tips.append("Add at least one uppercase letter.")

    if not has_digit(pw):
        tips.append("Add at least one number.")

    if not has_symbol(pw):
        tips.append("Add at least one special character.")

    if len(set(pw)) < 4:
        tips.append("Avoid repeating the same characters.")

    elif repeated_block(pw):
        tips.append("Replace repeated blocks with unrelated words.")

    return tips


def progress_bar(score):
    filled = score // 5
    empty = 20 - filled

    bar = "█" * filled + "░" * empty

    return bar


def get_color(strength):
    if strength == "Weak":
        return Fore.RED
    elif strength == "Medium":
        return Fore.YELLOW
    else:
        return Fore.GREEN


def main():
    display(Fore.CYAN + "=" * 50)
    display(Fore.CYAN + "PASSGUARD".center(50))
    display(Fore.CYAN + "Password Strength Analyzer".center(50))
    display(Fore.CYAN + "Version 1.1".center(50))
    display(Fore.CYAN + "=" * 50)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            pw = getpass.getpass("\nEnter Password: ")

    except getpass.GetPassWarning:
        display(Fore.RED + "Hidden input unavailable.")
        return False

    except (KeyboardInterrupt, EOFError):
        display(Fore.YELLOW + "\nOperation cancelled.")
        return False

    if not pw.strip():
        display(Fore.RED + "Error: Password cannot be empty.")
        return False

    if not pw.isprintable():
        display(Fore.RED + "Error: Invalid characters detected.")
        return False

    score = calculate_score(pw)
    strength = check_strength(score)
    suggestions = get_suggestions(pw)
    color = get_color(strength)

    display(Fore.CYAN + "\n" + "-" * 50)
    display("PASSWORD ANALYSIS REPORT")
    display(Fore.CYAN + "-" * 50)

    display(f"Password Length : {len(pw)} characters")
    display(f"Rule Score      : {score}/100")
    display(color + f"Strength        : {strength}")
    display(color + f"Progress        : {progress_bar(score)}")

    display(Fore.CYAN + "\nSECURITY RECOMMENDATIONS")
    display(Fore.CYAN + "-" * 50)

    if suggestions:
        for tip in suggestions:
            display(Fore.YELLOW + "[-] " + tip)
    else:
        display(Fore.GREEN + "[+] All strength rules passed.")

    display(Fore.CYAN + "\n" + "=" * 50)
    display("Local analysis | No password saved")
    display("Rule estimate only | No breach check performed")
    display(Fore.CYAN + "=" * 50)
    return True


def run():
    while True:
        if not main():
            break

        try:
            choice = input(
                "\nCheck another password? (y/n): "
            ).strip().lower()

        except (KeyboardInterrupt, EOFError):
            display("\nOperation cancelled.")
            break

        if choice != "y":
            display(Fore.GREEN + "\nThank you for using PassGuard!")
            break


if __name__ == "__main__":
    run()
