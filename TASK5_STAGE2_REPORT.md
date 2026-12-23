# Task 5 Stage 2 - Implementation report

Scope: audit finding H-2 (false confirmed credential findings) only.

Outcome: the audit examples (Telnet `Password:` prompt, `Authorization: Basic` text in an HTTP
response page) are no longer Confirmed. The prompt is an Indicator; the page gives no credential
finding. FTP `PASS`, Telnet password entry, and HTTP Basic headers on connections with an observed
SYN are Confirmed. Without the SYN, an HTTP Basic header is only an Indicator.

Design: per-direction sequence tracking and two small state machines, not TCP reassembly. Credential
values are not returned, logged or written: HTTP holds only the unfinished line in memory, Telnet
only a character count.

Environment: Linux, Python 3.13.18. **Windows 11 / Python 3.15 and Streamlit NOT yet checked.**

Results:
- Baseline at df2c636: 249 passed.
- After the change: 309 passed, 0 failed (249 existing + 60 new).
- `compileall`: exit code 0. pyflakes: clean on the three changed or new Python files.
- Random-input run (1,500 sequences): no exceptions.
- Secrets: a test checks the result data, JSON data, HTML, PDF, captured logs and the log file.

See TASK5_STAGE2_CHANGELOG.md for behaviour changes and limitations.
