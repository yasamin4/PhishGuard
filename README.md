# PhishGuard

PhishGuard is a web-based phishing email analyzer built with Python and Flask. It allows users to either paste suspicious email text or upload `.eml` files for analysis. The system extracts key indicators such as URLs, domains, IP addresses, and email addresses, then applies whitelist filtering and rule-based scoring to classify the email as **Safe**, **Suspicious**, or **Malicious**.

## Features

- Analyze pasted email text
- Upload and analyze `.eml` files
- Extract URLs, domains, IP addresses, and email addresses
- Detect suspicious phishing-related keywords
- Detect shortened links
- Detect IP-based URLs
- Apply whitelist filtering to reduce false positives
- Generate a phishing risk score
- Return a final verdict:
  - Safe
  - Suspicious
  - Malicious
- Display results in a clean web interface

## Tech Stack

- **Python**
- **Flask**
- **HTML / CSS / JavaScript**
- **BeautifulSoup**
- **python-magic**

## How It Works

1. The user pastes suspicious email text or uploads an `.eml` file.
2. The application extracts the email content.
3. It finds observables such as:
   - URLs
   - domains
   - IP addresses
   - email addresses
4. It checks whether any of these values are whitelisted.
5. It applies rule-based phishing scoring based on:
   - suspicious keywords
   - shortened URLs
   - IP-based links
   - number of links found
6. It generates:
   - a score
   - a verdict
   - a list of reasons explaining why the email was flagged

## Example Detection Logic

PhishGuard increases the phishing score when it detects patterns such as:

- keywords like `urgent`, `verify`, `password`, `suspended`, `click now`, `login`
- shortened links such as `bit.ly`
- links that use raw IP addresses instead of domain names
- multiple suspicious links in the same email

## Project Structure

```text
PhishGuard/
│
├── app/
│   ├── templates/
│   │   └── index.html
│   ├── static/
│   ├── thephish_app.py
│   ├── list_emails.py
│   ├── whitelist.json
│   └── requirements.txt
│
├── README.md
└── LICENSE
```

## Installation

Clone the repository:

git clone <your-repo-link>
cd PhishGuard

Install the dependencies:

pip3 install -r app/requirements.txt

## How to Run

Run the application with:

python3 app/thephish_app.py

Then open it in your browser:

http://127.0.0.1:8080

## Example Input

Subject: Urgent account verification

Dear user,
Your account has been suspended.
Please click now to verify:
http://192.168.1.2/login
http://bit.ly/reset-account

## Example Output

Verdict: Malicious
Reason(s):
Suspicious keyword detected
Shortened URL detected
IP-based URL detected

## Why I Built This

I built this project to explore practical phishing detection techniques in a simple web application. I wanted to create a tool that could take suspicious email content, extract useful indicators, and explain why an email might be dangerous using rule-based analysis.

## Future Improvements

Add scan history
Export results as JSON
Improve subject and header parsing
Add sender/domain mismatch detection
Add more phishing detection rules
Improve the user interface further

## License

This project is licensed under the terms of the LICENSE file included in the repository.
