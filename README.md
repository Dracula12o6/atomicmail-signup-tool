# AtomicMail Signup Tool

Simple CLI tool to create [Atomic Mail](https://atomicmail.io) accounts automatically.

- Interactive prompts (no CLI flags required)
- Scarnox hCaptcha solving
- Optional proxy rotation from `proxies.txt`
- Handles identity collect + challenge flow (captcha / POW)
- Saves results to two files:
  - `accounts.txt` -> `email:password`
  - `accounts_full.txt` -> `email:password:seed_phrase`

## Requirements

- Python 3.10+
- A [Scarnox](https://scarnox.com) API key

## Setup

```bash
pip install -r requirements.txt
```

Create a `.env` file (optional):

```env
SCARNOX_KEY=your_scarnox_api_key
# Optional:
# SCARNOX_CAPTCHA_TYPE=PopularCaptchaTaskProxyless
# SCARNOX_SITE_URL=https://atomicmail.io/app/auth/sign-up
```

If you want to use proxies, put them in `proxies.txt` (one per line):

```text
http://user:pass@host:port
http://host:port
```

## Usage

```bash
python signup.py
```

The tool will prompt for:

- How many accounts to create
- Scarnox API key (if not set in `.env`)
- Whether to use proxies from `proxies.txt`

## Output

Two files are written in the project folder:

### `accounts.txt`
```text
email@atomicmail.io:password
```

### `accounts_full.txt`
```text
email@atomicmail.io:password:seed phrase words...
```

## Notes

- The seed phrase is the account recovery phrase. Keep `accounts_full.txt` private.
- Proxy rotation is optional. For testing, you can run without proxies.
- Account creation may occasionally fail due to captchas/rate limits/network issues; the tool logs errors and continues with the next account.
- This project is for educational/automation workflow purposes. Use responsibly and follow AtomicMail's terms.
