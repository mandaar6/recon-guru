# DISCLAIMER — reconGuru

## Ethical Use Statement

reconGuru is a cybersecurity reconnaissance tool designed and distributed for **lawful, authorized security testing only**. The tool is intended exclusively for:

- Security researchers testing systems they **own** or have **explicit written authorization** to test
- Bug bounty hunters operating within the scope defined by a program's policy
- Penetration testers engaged under a signed statement of work or rules of engagement
- Security professionals conducting internal assessments of their organization's assets

## Legal Warning

**Unauthorized scanning, probing, or enumeration of systems you do not own or do not have explicit written permission to test is illegal in most jurisdictions**, including but not limited to:

- The United States Computer Fraud and Abuse Act (CFAA), 18 U.S.C. § 1030
- The United Kingdom Computer Misuse Act 1990
- The European Union Directive on Attacks Against Information Systems (2013/40/EU)
- Canada's Criminal Code, Section 342.1

**Misuse of reconGuru may result in civil liability and/or criminal prosecution.**

The developers and contributors of reconGuru:
- Accept **no liability** for damages caused by unauthorized use of this tool
- Do **not condone** any illegal or unethical activity
- Are **not responsible** for how this software is used

## Authorization Confirmation Prompt

By default, reconGuru displays an authorization prompt before each scan:

```
You are about to scan <domain>. Confirm you have authorization
to test this target? [y/N]:
```

This prompt can be suppressed with `--no-confirm` **only for automated, pre-authorized workflows**. Never suppress this prompt unless you have confirmed authorization in writing.

## Responsible Disclosure

If you discover a vulnerability while using reconGuru:

1. **Do NOT exploit** it beyond what is necessary to demonstrate the issue
2. **Document** your findings responsibly
3. **Disclose** the vulnerability to the asset owner through their responsible disclosure / bug bounty program
4. **Allow reasonable time** for the organization to remediate before public disclosure
5. Follow the principles of coordinated disclosure as described by [CERT/CC](https://www.kb.cert.org/vuls/govdisclosure/)

## Third-Party Tools

reconGuru orchestrates third-party security tools (masscan, nmap, gowitness, searchsploit, etc.). Users are responsible for complying with the licensing terms and legal restrictions of each tool they use. Ensure you understand the implications of running active network scanners on any target.

## No Warranty

reconGuru is provided **"as is"**, without warranty of any kind, express or implied. The authors assume no responsibility for errors, omissions, or any damages arising from the use of this software.

---

*By using reconGuru, you acknowledge that you have read, understood, and agree to the terms described in this disclaimer.*
