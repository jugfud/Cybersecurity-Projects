# Cybersecurity-Projects
Progressive cybersecurity learning projects in Python
# Cybersecurity-Projects

Progressive cybersecurity learning projects in Python — built step by step,
with understanding first, in an isolated lab environment.

This repository documents my learning journey: each project is a small,
focused Python CLI tool, numbered in the order I build them. Every project
folder contains its own README, code, tests, and examples.

## Roadmap

| # | Project | What it teaches | Status |
|---|---------|-----------------|--------|
| 01 | [Hash Identifier](01-hash-identifier/) | Identifying likely hash algorithms from their shape, with confidence levels and reasons | ✅ Done |
| 02 | HTTP Headers Scanner | Checking security-related HTTP response headers | 🔜 Planned |
| 03 | Password Manager | Secure credential storage fundamentals | 🔜 Planned |
| 04+ | Networking & defensive security | To be defined as I progress | 🔜 Planned |

## Project 01 — Hash Identifier

A Python CLI tool that identifies the likely algorithm behind a hash
(MD5, SHA-1, SHA-256, bcrypt, Argon2, ...) from its length, charset, and
prefix. Instead of claiming false certainty, it returns ranked candidates
with a confidence level and the reason behind each one — because MD5 and
NTLM, for example, have exactly the same shape.

Features: `argparse` CLI, single or multiple inputs, `--file` batch mode,
timestamped text/JSON reports, and tests.

## How I work

- **Understanding before execution** — I want to know what each step does
  and why, before running it.
- **Isolated lab** — experiments run inside a Kali Linux VM, separate from
  my primary Windows installation.
- **Production-quality CLI tools** — `argparse`, error handling, structured
  reports, and tests in every project.
- **Defensive mindset** — these tools are for learning and for testing
  systems I own or am authorized to test.

## Environment

Windows 10/11 · Kali Linux (VirtualBox) · WSL2 · Docker Desktop · Python 3

## Disclaimer

Everything here is for education and authorized security testing only.
Only test systems you own or have explicit permission to test.
