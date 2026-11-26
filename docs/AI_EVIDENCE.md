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
| Claude Code | 26 Nov 2026 | Comparison with the assessment scenario, encryption at rest with the cryptography library, separate audit database, tests and related report updates; test plan, architecture and data model diagrams, stakeholder table, project plan, deployment guide and Dockerfile. Final review against the brief: evidence delete feature, more code comments, ethical requirements, report corrections and AI image labels; ethical reflection section and clearer wording in Appendix D. |

## D.3 Claude (claude.ai), 4 November 2026

I made the first version of the project on 4 November 2026 with Claude in the web browser (claude.ai). That chat was in a Claude account I used before, which I can no longer open, so I cannot include screenshots of it. The earliest saved evidence is the prompt I typed into Claude Code at 08:59 UTC on 5 November 2026, when I continued working on that first version in VS Code: "see this file i have created this projec tin the web." ("In the web" means on the claude.ai website.)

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

## D.6 Claude Code session, 5 November 2026

Most of the AI help in this project came from Claude Code in VS Code. Long sessions are summarised automatically when they run out of space, so earlier parts cannot be shown in full. The screenshot below shows the session header and date of a Claude Code session on this project on Thursday 5 November 2026. The work done in each Claude Code session can also be checked against the dated commits and pull requests on GitHub (report Section 4.5). The line "This session is being continued from a previous conversation" in Figure D3 is Claude Code's own automatic message: it means Claude Code summarised the earlier part of the same chat to free up space. It does not refer to work by anyone else.

![Claude Code session on this project, Thursday 5 November 2026, 4:16 PM.](ai_evidence/claude_code_2026-11-05_session.png)

*Figure D3: Claude Code session on this project, Thursday 5 November 2026, 4:16 PM.*

## D.7 AI-generated images

As the brief requires, AI-generated images are labelled:

- Figures 1, 2 and 3 (trust boundaries, architecture, data model) were drawn by a script that Claude Code wrote on 26 November 2026; each caption says so. The SVG sources are in docs/diagrams.
- The shield logo and the favicon (support/static/logo.svg, favicon.svg) are not AI-generated: I designed both myself in Canva. On 10 November 2026 Cursor changed their colours to match the new theme (Figure D1).
- The interface screenshots (Figures 5 to 14) and the test run (Figure 4) are real screenshots of the running application, not AI-generated images.
