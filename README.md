# PhishScan

PhishScan is a command line tool that analyzes a suspicious email file (.eml, .msg, .txt or mbox).
It reads the headers, links and attachments, extracts the indicators (IPs, domains, URLs, file hashes),
checks them on VirusTotal, AbuseIPDB and MXToolbox, and gives a final verdict with a risk score from 0 to 100.

It runs the same way on Windows, macOS and Linux.

![Demo](docs/demo.gif)

## Requirements

| Item | Needed | Notes |
|---|---|---|
| Python | Yes | Version 3.8 or newer |
| Python packages | No | The tool uses only the Python standard library |
| extract-msg | Optional | Only to open Outlook .msg files directly |
| certifi | Optional | Only if you get "SSL certificate" errors when calling the APIs |
| API keys | Optional | VirusTotal, AbuseIPDB, MXToolbox (free accounts). Without keys, use --offline |

The file requirements.txt lists the optional packages. You do not need to install anything for normal use.

## Installation

### Windows 10 / 11

1. Install Python from https://www.python.org/downloads/ and tick "Add python.exe to PATH" during setup.
2. Open PowerShell or CMD and check the version:

   ```
   python --version
   ```

3. Download the tool. Either use "Code > Download ZIP" on GitHub and extract it, or run:

   ```
   git clone https://github.com/0xFahdx/email_scan.git
   cd email_scan
   ```

4. Optional packages:

   ```
   python -m pip install -r requirements.txt
   ```

On Windows you can also use `py` instead of `python`.

### macOS

1. Open Terminal and check Python:

   ```
   python3 --version
   ```

   If it is missing, install it from https://www.python.org/downloads/ or with Homebrew: `brew install python`.

2. Download the tool:

   ```
   git clone https://github.com/0xFahdx/email_scan.git
   cd email_scan
   ```

3. Optional packages:

   ```
   python3 -m pip install -r requirements.txt
   ```

### Linux (Ubuntu, Debian, Kali, Fedora)

1. Install Python and git if they are not there:

   ```
   sudo apt install python3 python3-pip git      # Ubuntu / Debian / Kali
   sudo dnf install python3 python3-pip git      # Fedora
   ```

2. Download the tool:

   ```
   git clone https://github.com/0xFahdx/email_scan.git
   cd email_scan
   ```

3. Optional packages:

   ```
   python3 -m pip install -r requirements.txt
   ```

## API keys (one time)

Create free accounts and copy your API key from each site:

- VirusTotal: https://www.virustotal.com/gui/my-apikey
- AbuseIPDB: https://www.abuseipdb.com/account/api
- MXToolbox: https://mxtoolbox.com/User/Api/

Then run the setup command and paste the keys when asked:

```
python phishscan.py --setup
python phishscan.py --check-keys
```

The keys are saved in a local config.json file, which is ignored by git and never uploaded.
You can also set them as environment variables: VT_API_KEY, ABUSEIPDB_API_KEY, MXTOOLBOX_API_KEY.
Never write your keys inside the code or commit them to GitHub.

On macOS and Linux use `python3` instead of `python` in all commands.

## How to run

1. Save the suspicious email as a file. In Outlook on the web or Gmail use "Download message" or "Show original"
   to get a .eml file. In Outlook desktop drag the email to a folder to get a .msg file.
2. Open a terminal inside the tool folder.
3. Run the tool on the file:

   ```
   python phishscan.py suspicious.eml
   ```

4. Read the verdict printed at the end, then open the HTML report from the results folder.

Other ways to run it:

| Command | What it does |
|---|---|
| `python phishscan.py mail.eml` | Full analysis with API lookups |
| `python phishscan.py mail.eml --offline` | Local analysis only, no API calls, no keys needed |
| `python phishscan.py emails_folder/` | Analyze every email in a folder and write a summary CSV |
| `python phishscan.py mail.eml --open` | Open the HTML report when done |
| `python phishscan.py mail.eml -o results` | Choose the output folder |
| `python phishscan.py mail.eml --no-mxtoolbox` | Skip MXToolbox (free plan has a daily limit) |
| `python phishscan.py mail.eml --vt-limit 4` | Limit VirusTotal lookups per email (free plan: 4 per minute) |
| `python phishscan.py` | Interactive mode, asks for the file path |
| `python phishscan.py --help` | Show all options |

## How the result is produced

The tool runs these steps for every email:

1. Load: reads the file and parses headers, body (text and HTML) and attachments.
2. Extract: collects the indicators: sender and Return-Path, the originating IP from the Received headers,
   all links and their domains, public IPs, and attachment names with their SHA-256 hashes.
3. Analyze locally: checks SPF, DKIM, DMARC and Microsoft compauth results, display name and domain
   mismatches, brand impersonation, lookalike domains, URL shorteners and raw IP links, urgency words,
   HTML tricks (forms that ask for passwords, auto redirects, hidden zero-width characters, link text that does not match the real link), and risky attachment types.
4. Check reputation online (skipped with --offline):
   - VirusTotal: reputation of IPs, domains, URLs and attachment hashes.
   - AbuseIPDB: abuse score, country and usage type of the sender IP.
   - MXToolbox: blacklist, SPF and DMARC checks for the sender domain.
5. Score: every finding has a severity (Critical, High, Medium, Low, Info) and a weight. The weights are added
   to a risk score between 0 and 100.
6. Verdict: the score is mapped to a verdict and written to the reports.

| Score | Verdict | Meaning |
|---|---|---|
| 60 to 100 | MALICIOUS | Very likely phishing. Do not click or reply. Quarantine and block the IOCs |
| 30 to 59 | SUSPICIOUS | Needs manual review before anyone interacts with it |
| 10 to 29 | LOW RISK | Weak signals only. Probably legitimate or marketing |
| 0 to 9 | CLEAN | No significant phishing indicators |

## Output files

Each email gets its own folder inside phishscan_results:

| File | Content |
|---|---|
| report.html | Full report to open in a browser |
| report.txt | Same report as plain text |
| report.json | Machine readable result, for scripts or a SIEM |
| indicators.csv | All findings with severity and evidence |
| iocs.csv | IPs, domains, URLs and hashes, ready to block |
| headers.txt | The raw email headers |

Recipient addresses are masked in the reports by default. Use --no-redact to keep them.

## Example result

A real phishing sample (fake Bradesco Livelo points email) gave this result:

| Mode | Verdict | Score |
|---|---|---|
| --offline | SUSPICIOUS | 54 / 100 |
| Full (with API keys) | MALICIOUS | 65 / 100 |

Main findings: compauth=fail, display name impersonates "bradesco" from a domain that is not official,
urgency words, no SPF and no DMARC record on the sender domain (confirmed by MXToolbox), and the sender IP
belongs to a cloud hosting data center (AbuseIPDB).

The full console output is in docs/sample-1-live.txt and docs/sample-1-offline.txt.

## Run the tests

```
python -m unittest discover -s tests -v
```

## Project structure

```
phishscan.py          launcher, run this file
src/phishscan/        the tool code
  analyzers/          local checks (headers, auth, sender, URLs, HTML, attachments)
  intel/              VirusTotal, AbuseIPDB and MXToolbox clients
  reports/            HTML, text, JSON and CSV output
tests/                unit tests and sample emails
config.example.json   example config without real keys
requirements.txt      optional packages
docs/                 demo GIF and example output
```

## Notes

- Free API limits: VirusTotal 4 requests per minute, MXToolbox about 64 lookups per day.
  The tool waits between VirusTotal calls and caches results for 24 hours.
- Analyze emails only as saved files. Do not open links from the email in your browser.
