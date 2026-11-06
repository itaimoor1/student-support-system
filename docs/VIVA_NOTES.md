# Viva notes: how to justify your design decisions

Short answers you can say in your own words. Each one points to the file that proves it.

**1. Why SQLite and not MongoDB?**
The data is relational (students, cases, notes, messages, evidence). SQLite needs no extra server, supports foreign keys and CHECK constraints, and parameterised SQL prevents injection. Fewer moving parts means fewer things to misconfigure. (`support/db.py`)

**2. How do you stop SQL injection?**
Every query uses `?` placeholders, so input is never part of the SQL text. Filters like status come from a whitelist. Tests: `test_sql_injection_*`.

**3. How are passwords protected?**
Salted scrypt hashes (Werkzeug). Minimum 12 characters, common-password deny-list, no username inside the password (NIST SP 800-63B). Lock-out after 5 failures for 15 minutes. (`support/auth.py`, `support/security.py`)

**4. What is CSRF and how is it handled?**
A malicious site makes a logged-in user's browser send a hidden request. Every POST needs a random per-session token that only our pages know; cookies are also SameSite=Lax. (`security.csrf_protect`)

**5. What is IDOR and how do you prevent it?**
Changing `/case/5` to `/case/6` to read another person's case. Every case request goes through `load_case()`, which checks ownership/assignment on the server and returns 404 if not allowed. (`support/cases.py`, tests in `test_access_control.py`)

**6. Why can the admin not read case content?**
Separation of duties and least privilege. The most powerful technical role does not need to read the most sensitive data to manage accounts and assignments. Reduces insider and account-compromise impact.

**7. How is file upload made safe?**
Extension allow-list, magic-byte check, 5 MB limit, 10 files per case, random stored name outside the web root, download as attachment with `nosniff`. Tests: `test_upload_*`.

**8. How does the audit log prove nothing was changed?**
Each row stores the hash of the previous row (a hash chain). If any row is edited or removed, the chain breaks and the admin page shows exactly where. It is tamper-*evident*, not tamper-*proof*: someone with full database write access could recompute it, so export the latest hash elsewhere (residual risk RR5).

**9. What does your STRIDE analysis show?**
28 threats across the six categories, each mapped to a security requirement and a test (Section 3 of the report). Highest risks: IDOR, credential guessing, stored XSS, SQL injection.

**10. What are the limitations?**
No MFA, database/files not encrypted at rest by the app, no malware scanner, lock-out can be abused, SQLite single-writer. They are listed with fixes in Section 5.3.

**11. Which laws apply?**
UK GDPR and Data Protection Act 2018 (special-category data such as health and disability, security of processing, breach notification in 72 hours, subject access), Equality Act 2010, Computer Misuse Act 1990.

**12. How did you follow the SSDLC?**
Requirements and threat model first, then implementation in small commits, then automated tests (84), with deployment and maintenance notes in the README and report Section 4.4.

**13. Why no email notifications or external APIs?**
They would add third-party data flows and extra attack surface (e.g. email spoofing). In-app messaging meets "contact students" with less risk. Listed as future work.

**14. Why 404 instead of 403 for another student's case?**
403 confirms the case exists. 404 gives the attacker no information.

**15. How do sessions end when an account is disabled?**
The user record is re-read on every request and each user has a `session_version`. Disabling or changing a password increments it, which invalidates every existing session at once.

**16. Your app has JavaScript. Doesn't that make XSS more likely?**
Only one script file is allowed, and it is served by the app itself. The Content-Security-Policy is `script-src 'self'`, so inline scripts, `onclick=` handlers and scripts from other websites are blocked by the browser. An injected `<script>` tag is always inline or from elsewhere, so it still cannot run. A test checks every page for inline scripts. The first version had no JavaScript at all (`script-src 'none'`); I changed it to get live search and a show-password button, and wrote the trade-off in report Section 2.4 and 5.4.

**17. How does the live search work, and why "debounced"?**
The script waits until at least 3 letters are typed and the user pauses for 0.4 seconds, then fetches the same page the Enter key would load and swaps in the new results. Debouncing means one request per pause instead of one per key press, which is kinder to the server. The server still decides what each role may search: admins can never search by subject.

**18. What happens if JavaScript is turned off?**
Everything still works: search runs on Enter and password fields stay hidden. The script only adds convenience; no security decision depends on it.
