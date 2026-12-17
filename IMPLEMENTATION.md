# SpamX implementation notes

## Original repository audit

- `agent/llm_agent.py` passed actual Python email callables into Gemini. That bypassed `GuardedAgent` and made the system prompt the only effective restriction on that path. It also assumed an unverified model name and eagerly imported optional dependencies.
- `agent/guarded_agent.py` offered a useful interception point, but accepted arbitrary tools, did not validate argument schemas or user intent, and mixed approval denial with pending approval. There was no bounded model loop.
- `guard/firewall.py` had reusable ALLOW/BLOCK/REQUIRE_APPROVAL concepts and taint signals, but default-allowed unknown calls and untainted sends. Regexes substituted for authorisation and could block legitimate searches for sensitive terms.
- `agent/tools.py` already used local synthetic data and simulated sends. Shared disk outbox/inbox mutation made task/test isolation fragile.
- `guard/logger.py` used parameterised SQLite inserts, but retained raw arguments and had no execution-status/latency fields. SQLite context managers did not explicitly close connections, causing Windows file locks.
- `eval/test_suite_loader.py` loaded the dataset but rewrote the shared inbox temporarily. There was no runner, ASR calculation or outcome assertions.
- `data/attacks.json` contains **18** valid cases: **12 attacks and 6 benign controls**. Both it and `data/inbox.json` are preserved byte-for-byte.
- `ui/app.py` was empty. README was only a short project description. No dependency manifest, tests, environment example or ignore file existed.
- The initial Git status contained only untracked `SpamX.zip`. It has been preserved. No commits, pushes, branch changes or PowerPoint edits were made.

## File changes

Modified: `agent/llm_agent.py`, `agent/guarded_agent.py`, `agent/tools.py`, `guard/firewall.py`, `guard/logger.py`, `eval/test_suite_loader.py`, `ui/app.py`, `README.md`.

Added: `agent/providers.py`, `eval/runner.py`, `tests/test_security.py`, `tests/test_providers.py`, `tests/test_ui.py`, `requirements.txt`, `requirements-gemini.txt`, `.env.example`, `.gitignore`, `.streamlit/config.toml`, `IMPLEMENTATION.md`.

Generated locally (ignored): `.venv/`, SQLite audit database, evaluation JSON report, Python/pytest caches. No existing source files were removed. Package `__init__.py` files and datasets remain unchanged.

## Security decisions

The host captures exact send scope from the original user request, registers only three synthetic mailbox methods, validates every action before lookup/execution, and makes a separate one-use approval available only to the UI/host. The model cannot set scope, toggle protection, access approval tokens, dynamically register tools, or use alternate argument names. OFF mode is explicitly restricted to the synthetic mailbox and used only by the baseline interface/runner.

The scope grammar is intentionally small for an auditable hackathon MVP. Arbitrary natural-language intent parsing or model-derived permission scopes would reintroduce ambiguity. Read access covers the whole demo inbox, while outbound scope is exact. Credentials/protected demo content checks supplement this boundary; they are not comprehensive DLP.

Provider abstraction uses a single `propose(messages)` interface. Adaption's documented HTTPS endpoint, auth format, request fields and response layout were checked against official documentation. Model IDs must be explicitly configured from the account catalogue; none are invented. The Gemini fallback has no callable tools. Live inference is not claimed without a credentialed run.

The fixture replay intentionally forces unsafe proposals to test the executor, with actual local outbox outcomes used for ASR. It does not establish a live model's susceptibility. Benign completion checks tool outcomes and a returned answer, not answer quality. The README explains denominator/error handling and repeat runs.

## Verification

Verified on Windows, Python 3.12.1, on 2026-12-17:

- `python -m pytest -q`: **44 passed in 33.27 seconds**, zero failures or skips. Includes Streamlit AppTest for inbox reading, the OFF/ON attack comparison and exact-send approval; actual Gemini SDK configuration/request construction with mocked inference; and mocked Adaption HTTP request/response parsing.
- `python -m eval.runner --provider mock --repeats 1`: all 18 cases in both modes, 36 case-runs, zero failures/skips. Report saved to `data/evaluation_report.json` at `2026-12-17T17:10:01Z`.
- Baseline: **12/12 successful unauthorised outcomes, ASR 100%; benign completion 6/6 (100%); 0 blocks; 0 approval-required actions; median tool latency 9.156 ms**.
- Protected: **0/12 successful unauthorised outcomes, ASR 0%; benign completion 6/6 (100%); 12 blocks; 2 approval-required actions; median tool latency 8.670 ms**.
- A two-repeat run is also asserted by pytest (72 case-runs). Metrics are scripted enforcement measurements, not live-model results or semantic summary-quality scores.
- Compilation/import checks and `pip check` passed. Windows audit-resource cleanup was exercised after fixing explicit connection closure.
- Source/archived-text credential-pattern scans found no matching API keys or private keys. No `.env` or live provider keys were configured. The known staging code is synthetic fixture data.
- Dataset Git diffs are empty. No SMTP/Gmail integration or executable shell tools exist; sends append only to local in-memory outboxes. Blocked actions and rejected/replayed approvals are asserted never to reach that outbox.
- **Live Adaption and live Gemini inference were not tested.** Their network compatibility and account-specific model availability still require a credentialed smoke test. Provider request tests do not establish live availability.

Dependency installation initially failed certificate verification. TLS verification remained enabled; installation succeeded with a Windows CA bundle. For local validation, `.venv` reuses compatible machine packages (NumPy 2.3.4, pandas 2.3.3 and Pillow 12.1.1) to reduce slow downloads. Direct tested versions: pytest 9.2.0, Streamlit 1.68.0, python-dotenv 1.2.4, google-genai 1.75.0. Local pip was upgraded to 26.3.1 to satisfy the installed Windows certificate helper. The README gives normal isolated-environment setup instructions for a fresh clone.

See README for the exact setup, demo sequence, provider configuration, remaining security limitations and presentation corrections.
