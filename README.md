# PassGuard

[![License: MIT](https://img.shields.io/badge/License-MIT-008577.svg)](LICENSE)

**SkillMe Cybersecurity · Week 1**  |  Python 3.10+  |  63 automated tests  |  Offline

A local Python CLI that rates a sample password and explains which rules it missed. Built by Zeshan Ali for the SkillMe cybersecurity internship.

## Try it

Use Python 3.10+ in an interactive terminal. No third-party packages are required. Keep common_passwords.txt beside passguard.py.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe passguard.py
.\.venv\Scripts\python.exe -m unittest -v
```

On macOS or Linux run `python3 passguard.py` and `python3 -m unittest -v`. Type one demo input at the hidden prompt. Press Enter, then y to repeat or n to exit. If hidden input is unavailable, use a terminal instead of the IDE run pane.

| Public demo input | Score | Rating | Reason |
|---|---:|---|---|
| abc123 | 0 | Weak | Local list match |
| BlueSky42 | 66 | Medium | Nine characters and three categories |
| Demo!River2026# | 100 | Strong | Meets all current rules |
| Aa1!Aa1!Aa1!Aa1! | 49 | Weak | Four identical blocks |

## Why a perfect score became 49

The first version awarded full marks to four copies of the same mixed block. It counted four distinct characters and missed the repetition. The revised checker looks for the whole string inside two copies joined together with the outer characters removed. A match means a shorter block repeats exactly. The test suite covers full repeats, Unicode and partial repeats.

Length earns 4 points per character up to 60. Lowercase, uppercase, digits and symbols earn 10 each. A case-insensitive list match scores zero. Inputs shorter than eight characters, with fewer than four distinct characters, or made of identical repeating blocks score at most 49. Weak spans 0–49, Medium 50–99 and Strong requires 100.

## Privacy, scope and ethics

Use invented examples only. Never reuse the public samples. The program uses getpass, stops if hidden input is unavailable, and does not print, save or transmit the entered password. It displays length, rating and feedback. The 19-entry example list is read locally. A rule score cannot establish real-world safety. This version does not check breaches, estimate entropy or catch every predictable pattern.

Use this tool locally. Only test systems you own or have explicit written permission to test. Unauthorized scanning or attacks may be illegal.

## Verification

Run the unit suite above. The included GitHub Actions workflow runs it on pushes and pull requests. To measure statement coverage locally with the optional coverage package installed, run:

```sh
python -m coverage run -m unittest
python -m coverage report -m passguard.py
```

For a manual check, verify that characters stay hidden, y repeats the prompt, and Ctrl+C at the repeat prompt exits cleanly.

## Development notes

I used ChatGPT for coding assistance, debugging and test design. I ran the CLI and test suite locally in PyCharm. The four public inputs above reproduce the cases in my Week 1 demo.

## License

PassGuard is distributed under the [MIT License](LICENSE). Copyright © 2026 Zeshan Ali.

## Internship

I built PassGuard during my remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity) at [SkillMe](https://www.skill-me-intern.in/). The SkillMe team reviewed and approved my Week 1 milestone, **Password Strength Rules in Python**.

[Verified proof of work](https://www.skill-me-intern.in/portfolio.html?student_id=4620) · [Week 1 demo on LinkedIn](https://www.linkedin.com/posts/zeshan-ali-265aa4403_skillme-cybersecurityinternship-internship-ugcPost-7543574902176444417-UkNf/)
