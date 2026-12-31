# PassGuard | Week 2
[![License: MIT](https://img.shields.io/badge/License-MIT-008577.svg)](LICENSE)

**Entropy and common password detection** · Zeshan Ali · SkillMe Cybersecurity

Why did a 100-point example drop to 80? The original rules rewarded length and variety. The new report shows the earlier score alongside the adjusted score so you can see what a predictable year changes.

## Run locally

Extract the ZIP and open a terminal inside PassGuard. Use Python 3.10 or newer. The checker uses only the standard library. Keep common.txt beside passguard.py.

```sh
python passguard.py
```

Use python3 if your system requires it. Type an invented example at the hidden prompt and press Enter. Choose y to repeat or n to finish. Use an interactive terminal if hidden input is unavailable.

## Reproduce the comparison

| Public example | Idealized bits | Baseline | Week 2 | Finding |
|---|---:|---:|---|---|
| abc123 | 31.0 | 0 | 0 Weak | Exact list match |
| BlueSky42 | 53.6 | 66 | 66 Medium | No new patterns |
| Password2024! | 85.2 | 92 | 49 Weak | Common word and year |
| Demo!River2026# | 98.3 | 100 | 80 Medium | Year |
| Cedar!River7Moon | 104.9 | 100 | 100 Strong | All implemented rules passed |

**How to read the bits.** The estimate is length × log₂(pool size). For Password2024! the 13 characters span 26 lowercase, 26 uppercase, 10 digits and 32 symbols. That gives 13 × log₂(94) ≈ 85.2 bits under independent uniform selection. A familiar word followed by a year violates that assumption. The program reports the estimate separately from its rule score. Spaces add one possible character. Unicode classes use approximate ASCII sizes and uncategorized characters count individually.

**Scoring.** Length earns four points per character up to 60. Each of the four classes earns ten. Exact case-insensitive matches in the 31-entry local list score zero. Fewer than eight characters, fewer than four distinct characters or a repeating whole block cap the baseline at 49.

Week 2 preserves already Weak scores. An embedded alphabetic list entry or two distinct pattern categories cap the score at 49. A single other category costs 20 points. The detector checks years 1900–2099, runs of three identical characters and four consecutive characters along a keyboard row, digit row or alphabet in either direction. Weak is 0–49, Medium is 50–99 and Strong is 100.

## Verify

In a virtual environment run

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -v
```

The suite also runs with python -m unittest -v without extra packages. The GitHub Actions workflow is configured for Ubuntu and Windows. For a manual privacy check, confirm typing stays hidden and the report contains no entered password.

## Privacy and scope

Only use invented examples. Never reuse these public samples. The checker reads a local list, hides input with getpass and stops if hiding fails. It does not save, echo or send input. It displays length and pattern categories. The short list can miss common choices and substring checks can flag coincidences. No breach lookup is performed. A high score offers no guarantee.

Use the tool locally and only test systems you own or have explicit written permission to test. Unauthorized scanning or attacks may be illegal.

## Development notes

Week 2 used ChatGPT for implementation, testing and a PowerShell-style walkthrough based on actual CLI results. The suite passed all 76 tests on Python 3.12. The Week 1 examples and original scoring are in the [previous version](https://github.com/zeshanalioffical00-lab/PassGuard/tree/54afba1916391a9391b1954f24ea12f3fffe1dfd).

## License

PassGuard is distributed under the [MIT License](LICENSE). Copyright © 2026 Zeshan Ali.

## Internship

I built PassGuard during my remote [cybersecurity internship](https://www.skill-me-intern.in/internships/cybersecurity?utm_source=github&utm_medium=readme&utm_campaign=project_readme) at [SkillMe](https://www.skill-me-intern.in/?utm_source=github&utm_medium=readme). The SkillMe team reviewed and approved both milestones below.

[![SkillMe cybersecurity internship](https://img.shields.io/static/v1?label=SkillMe&message=cybersecurity%20internship&color=4f46e5)](https://www.skill-me-intern.in/portfolio.html?student_id=4620)

| Week | Milestone | Status | LinkedIn |
| --- | --- | --- | --- |
| 1 | Password Strength Rules in Python | Approved | [Week 1 demo](https://www.linkedin.com/posts/zeshan-ali-265aa4403_skillme-cybersecurityinternship-internship-ugcPost-7543574902176444417-UkNf/) |
| 2 | Entropy and Common Password Detection | Approved | [Week 2 demo](https://www.linkedin.com/feed/update/urn:li:ugcPost:7543924644693565440/) |

[Verified Proof of Work](https://www.skill-me-intern.in/portfolio.html?student_id=4620)
