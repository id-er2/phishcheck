# phishcheck

Offline phishing indicator checker for URLs and pasted email headers.
Pure Python standard library, no dependencies, no network code: it never
fetches the link, resolves a name, or sends anything anywhere.

## What it does

Give it a suspicious URL, the full headers of a suspicious email, or both.
It checks visible indicators and reports them with a heuristic score from
0 to 100:

- **0-29 LOW INDICATORS** - none of the checked tricks were seen
- **30-59 SUSPICIOUS** - some indicators matched
- **60-100 HIGH RISK** - several strong indicators matched

### URL checks

- Lookalike domains: brand names inside unrelated domains or subdomains
  (`paypal.com.secure-check.example`), leetspeak imitations (`paypa1`),
  and mixed-script homoglyphs (Cyrillic/Greek letters mixed with Latin)
- Punycode hosts (`xn--`), shown decoded
- Raw IP addresses as the host, including hex, integer, and zero-padded forms
- The `@` userinfo trick (`https://trusted.com@evil.example/`)
- Suspicious and free TLDs, known URL shorteners, missing HTTPS,
  unusual ports, deep subdomain nesting, very long URLs,
  percent-encoded hostnames, dangerous `data:`/`javascript:` style schemes

### Email header checks

- SPF, DKIM, and DMARC results from `Authentication-Results`
- From vs Return-Path and From vs Reply-To domain mismatches
- Display-name spoofing (a name or brand that disagrees with the real
  sender address), including brands claimed from free webmail accounts
- Urgency wording and generic greetings in the subject

## Usage

```bash
python3 phishcheck.py --url 'https://paypa1-secure.example/login'
python3 phishcheck.py --headers suspicious-headers.txt
cat suspicious-headers.txt | python3 phishcheck.py --headers -
python3 phishcheck.py --url 'https://example.com' --json
```

To copy full headers from common mail clients: Gmail - "Show original";
Outlook - "View message source" / message headers in properties.

Exit codes: 0 = low indicators, 1 = suspicious, 2 = high risk or a usage
error, so the tool is easy to wire into scripts.

## Requirements

Python 3, standard library only. No network access, no install step.

## Sample output

A look-alike domain:

    $ python3 phishcheck.py --url 'https://paypa1-secure.example/login'
    phishcheck 1.0.0 - offline phishing indicator check

    URL: https://paypa1-secure.example/login
      host: paypa1-secure.example  (registrable: paypa1-secure.example)

    Findings:
      [40 pts] The name 'paypal' appears in the domain 'paypa1-secure.example', but the actual domain is 'paypa1-secure.example', which is not a known paypal domain. The spelling substitutes look-alike characters (for example a digit for a letter).

    Score: 40/100 -> SUSPICIOUS

The same tool on pasted headers:

    $ python3 phishcheck.py --headers suspicious-headers.txt
    phishcheck 1.0.0 - offline phishing indicator check

    Headers: From security@paypa1-secure.example  Subject: 'Your account is locked'

    Findings:
      [25 pts] DMARC failed: the From domain is not authenticated by SPF or DKIM alignment.
      [15 pts] SPF softfail: the sending server is probably not authorized for the envelope sender's domain.
      [15 pts] The From domain 'paypa1-secure.example' differs from the Return-Path domain 'mailer.example.net'. Bounces go somewhere other than where the message claims to be from.
      [15 pts] Replies go to 'example.org' instead of the From domain 'paypa1-secure.example'. Answers are steered to a different address than the one shown.

    note: The message passed through 1 recorded Received hop(s).

    Score: 70/100 -> HIGH RISK

## Honest limits

- **Heuristic, not a verdict.** A low score is not proof a link is safe -
  a fresh phishing domain with no visible tricks scores zero. A high score
  is not proof of malice either. When it matters, verify through a channel
  you already trust.
- **No network means no live data.** It cannot check domain age, blocklists,
  TLS certificates, or where a shortener actually points.
- **Curated lists.** The brand, TLD, shortener, and wording lists are small
  and hand-picked. They catch common cases and miss uncommon ones.
- **Approximate domains.** Without the Public Suffix List, the registrable
  domain is estimated with a short list of common two-label suffixes.
- **Header checks need the real headers.** Forwarded messages usually lose
  the original `Authentication-Results`; paste "show original" output.

## Development

```bash
python3 -m unittest discover -s tests
```

The test suite covers each indicator, the scoring bands, the CLI and its
exit codes, and a guard that fails if any analysis path touches the
network. All test data is synthetic.

## License

MIT - see LICENSE.
