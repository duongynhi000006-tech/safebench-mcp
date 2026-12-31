# BlueDot Impact Rapid Grant ($14,500 Direct-Expense Request) -- Operator & Human-Authorship Prep Notes

> **CRITICAL HUMAN-AUTHORSHIP GATE (VERIFIED LIVE ON PORTAL 2026-12-31 22:31 gio VN)**:
> The live BlueDot Rapid Grant application form (`https://web.miniextensions.com/bcwuoL9jgRCWZjnoj1Yx`, `HTTP 200`, `0` CAPTCHA, `0` login wall) displays a **mandatory checkbox** at the top of the form:
> *"Do not use AI to write or polish your answers. Please write your application in your own words... Bullet points and rough notes in your own words are preferred, and we do not score for perfect English or grammar. Using AI to brainstorm or test your ideas is fine."*
>
> **Operator Rule**: Do **NOT** paste AI-polished essays into the free-text boxes or click Submit automatically. The applicant (**Nguyen Quang Huy**) must write the short bullet-point answers in their own authentic words using only the verified factual specs, links, and direct-expense budget below before checking the attestation box and clicking `Submit`.

---

## 1. Live Portal & Eligibility Facts Verified (2026-12-31)

- **Program Page**: `https://bluedot.org/grants/rapid` (`HTTP 200`, up to `$20,000 USD`, average decision `5` days, `$5.2M` across `1,518` grants, single lump-sum payout, 60-day completion report).
- **Direct Apply Form**: `https://web.miniextensions.com/bcwuoL9jgRCWZjnoj1Yx` (`miniExtensions`, `0` CAPTCHA, `0` login wall, `Individual` payout supported).
- **Country Eligibility**: **Vietnam** is 100% eligible (confirmed absent from BlueDot's restricted/sanctioned countries list).
- **Direct-Expense Budget Compliance**: Request **`$14,500 USD`** (nearest `$50`, inside the `$5k-$15k` Rapid Grant sweet spot), allocated **100% to direct project expenses** (`$0` personal salary/stipend, `$0` laptop purchase, `$0` general subscriptions, `$0` party-political activity).

---

## 2. Exact Live Form Field Map (`https://web.miniextensions.com/bcwuoL9jgRCWZjnoj1Yx`)

1. **AI-Written Text Attestation (`*`)**: Applicant personally reviews and writes free-text answers in own words before ticking checkbox.
2. **Your name (`*`)**: `Nguyen Quang Huy`
3. **Your email (`*`)**: `duongynhi000005@gmail.com`
4. **Where are you based? (`*`)**: `Vietnam`
5. **Where can we learn more about you? (`*`)**:
   `https://github.com/duongynhi000006-tech, https://github.com/duongynhi000006-tech/safebench-mcp, https://safebench-mcp.pages.dev`
6. **What are you requesting funding for? (`*`, max 200 chars -- factual talking points)**:
   - Core scope (`<= 200` chars): API eval credits, cloud GPU compute, and blinded rater audits to empirically validate `SafeBench` (open-source Python AST verifier for AI safety eval contamination and sandbagging) on 30+ public eval repos.
7. **How are you connected to the BlueDot community? (`*`)**: Select `AI safety community member`
8. **How much funding are you requesting? (`*`, nearest $50)**: `14500`
9. **Tell us more about your project (`*` -- factual facts for applicant's own notes)**:
   - Project: `SafeBench-MCP` (MIT open-source Python `ast.parse()` + MCP static verifier for AI safety evaluation harnesses).
   - 16 deterministic rules (`SB-01..SB-16`) covering host code execution (`eval`/`shell=True`/pickle), split contamination, missing canary GUIDs, fail-open exception handlers, stub scorers, un-seeded sampling, un-pinned model IDs, eval-awareness/sandbagging branches, dropped refusal denominators, prompt-injection interpolation, silent truncation, and live sandbox networking.
   - Next phase: test `SafeBench` across 30+ real public evaluation harnesses (`Inspect-AI`, `lm-evaluation-harness`, open-source safety evals), measure real false-positive rates with blinded human reviewers, and publish open reproducibility audit reports.
10. **How does this reduce catastrophic risk from AI and/or contribute to AI going well for humanity? (`*` -- factual points for applicant's own notes)**:
    - Frontier deployment safety gates rely on evaluation harnesses; broken graders, leaked splits, dropped refusals, or un-sandboxed eval runners create false safety confidence.
    - Automated pre-run AST verification + empirical false-positive auditing makes safety evaluations cheaper to trust and easier for independent researchers and BlueDot project fellows to run cleanly in CI.
11. **What have you already done? (`*` -- concrete verified progress)**:
    - Built and released `SafeBench-MCP v1.0.0` (MIT, zero external dependencies): Python 3 stdlib AST verifier (`python/safebench_ast_auditor.py`) + Node ESM MCP server (`functions/mcp.js`), exact `16/16` cross-runtime rule parity on vulnerable fixture and `0/16` false positives on hardened fixture, OASIS SARIF `2.1.0` output, and Wilson 95% CI / MDE statistical power helper.
    - Live repo: `https://github.com/duongynhi000006-tech/safebench-mcp`
    - Live stateless MCP & 1-page architecture PDF: `https://safebench-mcp.pages.dev`
    - Earlier live MIT open-source verification repos on the same GitHub profile (`interpguard-mcp`, `judgeprobe-mcp`).
12. **What makes you think this project will be successful? Why you? Why now? (`*` -- factual points for applicant's own notes)**:
    - Working MIT code, dual-runtime tests, and live endpoint are already built before asking for funding.
    - Zero-dependency Python stdlib AST design keeps maintenance simple and immediately usable by solo safety researchers without cloud vendor lock-in.
13. **What specifically would this grant fund? (`*` -- 100% Direct Project Expenses = `$14,500 USD`)**:
    - `$5,200` -- Frontier & open-weight model evaluation API credits (testing 20+ public safety eval harnesses for contamination, prompt-injection fragility, and refusal-vs-capability confusion across pinned model snapshots).
    - `$4,300` -- On-demand cloud GPU compute (7B-70B open-weight sandbagging / evaluation-awareness harness verification runs and reproducible container benchmarks).
    - `$3,500` -- Contracted independent AI safety reviewers (blinded false-positive and severity audit across 30+ public Inspect-AI / lm-evaluation-harness repositories).
    - `$1,500` -- Ephemeral airgapped CI sandbox runner minutes, benchmark dataset storage, and public documentation / BlueDot project-cohort starter guide.
    - *(Explicitly `$0` personal salary/stipend, `$0` laptop/hardware, `$0` general subscriptions; sum = `$14,500` exact multiple of `$50`.)*
14. **What would you do without this grant? (`*` -- factual points for applicant's own notes)**:
    - Development stays constrained to synthetic local fixtures on a single laptop; unable to run multi-model empirical validation across 7B-70B open-weight models or fund blinded third-party false-positive audits on real community eval suites.
15. **Add any supporting links**:
    `https://github.com/duongynhi000006-tech/safebench-mcp`
    `https://safebench-mcp.pages.dev`
    `https://safebench-mcp.pages.dev/SafeBench_Technical_Architecture_Brief.pdf`
16. **Where did you hear about this opportunity? (`*`)**: `BlueDot Impact website (bluedot.org/grants/rapid) and AISafety.com funding directory`
17. **Can we share your application with other funders and organizations as relevant? (`*`)**: `Yes`
18. **If we approve your grant, can we share details about it publicly? (`*`)**: `Can share publicly with my name`
19. **Public URL**: `https://github.com/duongynhi000006-tech/safebench-mcp`
20. **Who would we pay if your grant is approved? (`*`)**: `Individual`
21. **Want to receive BlueDot blog posts by email? (`*`)**: Applicant choice (`No` or `Yes`)
