# AI use evidence (copy of report Appendix D)

This appendix gives dated evidence of all generative AI use, as the brief requires. The AI use statement itself is in AI_USE_STATEMENT.md in the GitHub repository. Email addresses have been removed from the excerpts for privacy. Times are UTC.

## D.1 Tools and references (APA)

- Anthropic. (2026). Claude [Large language model]. https://claude.ai
- Anthropic. (2026). Claude Code [AI coding assistant]. https://claude.com/claude-code
- Anysphere. (2026). Cursor [AI code editor]. https://cursor.com
- OpenAI. (2026). ChatGPT [Large language model]. https://chatgpt.com

## D.2 Timeline of AI use

| Tool | Dates | Used for |
|---|---|---|
| Claude (claude.ai) | 4 Nov 2026 | First version of the application, requirements and report draft. |
| Claude Code | 5 to 7 Nov 2026 | Admin privacy fix, case activity timeline, dashboard redesign and statistics, audit log pagination, show/hide password script, report updates, help with Git commits. |
| ChatGPT | 5 Nov 2026 | Research and review of the project; its suggestions were compared with Claude Code before choosing changes. |
| Cursor | 10 Nov 2026 | Colour theme, logo and favicon colours; filling in student details in the AI use statement. |
| Claude Code | 20 to 23 Nov 2026 | Help running the app, checking the project against the brief, rewriting the AI use statement and adding this appendix; test levels with new unit and end-to-end tests, code comments, audit concurrency fix, admin case paging, "Verify now" audit check, load test, and report sections on test levels, CSRF and library choices, and data storage and scalability. |
| Claude Code | 26 Nov 2026 | Comparison with the assessment scenario, encryption at rest with the cryptography library, separate audit database, tests and related report updates; test plan, architecture and data model diagrams, stakeholder table, project plan, deployment guide and Dockerfile. |

## D.3 Claude (claude.ai), 4 November 2026

The first version of the project was made with Claude on claude.ai on 4 November 2026, using a previous Claude account. That account's chat history is no longer available to me, so I cannot include screenshots of it. The earliest saved evidence is my Claude Code prompt at 08:59 UTC on 5 November 2026: "see this file i have created this projec tin the web."

## D.4 ChatGPT recommendation, 5 November 2026

I pasted this ChatGPT output into Claude Code at 09:23 UTC on 5 November 2026 (excerpt):

> "Yes. I recommend fixing both, but in this order.
>
> 1. Fix admin privacy (must do). Priority: High. Go with Option A. Hide case subjects from the administrator's All Cases table. Hide case subjects from the administrator's case details page. [...]
>
> 2. Add case activity timeline (recommended). Priority: Medium. I would implement this on both the student and officer case details pages. [...] Internal staff notes are never displayed in this timeline. [...]
>
> 3. Testing requirements. Before considering these changes complete, add tests covering: Admin views All Cases: Subject hidden. [...] Internal note added: Note content never appears in student timeline. [...]
>
> My final recommendation: Go ahead with both changes. Keep the existing architecture, SQLite implementation, authentication, authorization and all existing functionality unchanged."
>

## D.5 Cursor sessions, 10 November 2026

![Cursor session, 10 November 2026: colour theme change (matches commit 0c23703 of the same date).](ai_evidence/cursor_2026-11-10_theme_change.png)

*Figure D1: Cursor session, 10 November 2026: colour theme change (matches commit 0c23703 of the same date).*

![Cursor session, 10 November 2026: filling in student details in the AI use statement (matches commit c3015c6 of the same date).](ai_evidence/cursor_2026-11-10_ai_statement.png)

*Figure D2: Cursor session, 10 November 2026: filling in student details in the AI use statement (matches commit c3015c6 of the same date).*
