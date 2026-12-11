# Verifiable AI Investigator

> Research prototype · synthetic and public data only · not used by any police force

## Abstract

Verifiable AI Investigator helps police cyber cells investigate cyber crime with an AI agent whose every step is recorded in a tamper-evident, hash-chained ledger. It collects Windows, Linux and AWS cloud logs, links them by user, IP and credential into one attack timeline, maps each step to MITRE ATT&CK and to suggested IT Act 2000 / BNS 2023 sections, and explains its conclusion with the exact records used. Any change to evidence or AI steps is detected instantly, and the system prepares a case report and a Section 63 (BSA 2023) certificate draft for the officer to review and sign. Officers stay in control: nothing is final until they approve.

## What makes it different

Most agent logs prove that a saved record was not *changed*. This project also checks that the agent did not
*hide, skip, insert, reorder or fake* a step (completeness): the plan is committed to the ledger before the agent
runs, every step is recorded by the ledger (not by the agent), and offline steps can be replayed to check their
outputs. See [docs/NOVELTY.md](docs/NOVELTY.md).

## Repository layout

```
vai/common    shared data contract (models.py)      – Claude 0
vai/evidence  log ingest, correlation, timeline      – Claude 1
vai/ledger    hash chain, Merkle proofs, completeness – Claude 2
vai/agent     investigator agent (offline rules, optional LLM) – Claude 3
vai/legal     law mapping, case report, s.63 draft   – Claude 4
vai/web       FastAPI + plain HTML/JS UI             – Claude 5
data/sample   synthetic + public demo data
results/      experiment outputs and figures
docs/         CONTRACT, STATUS, NOVELTY, ui-preview
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest
python scripts/integration_run.py
```

Optional LLM: copy `.env.example` to `.env` and set `LLM_API_KEY`. Without it, the agent runs fully offline with
rule-based reasoning.

## Honesty notes

- Law sections are **suggestions — the officer confirms**.
- The system produces **verifiable** records; whether evidence is admissible is for a court to decide.
- Every conclusion lists the record IDs it used and its limitations.
- All names, companies and FIR numbers in demos are fictional.


## Evaluation (Dec 2026)

`python experiments/evaluate.py` writes `experiments/results.json`.

**Fixes in this version:** the web view mapped ledger entries to plan steps by position, so a clean run showed
half of its entries as "unplanned steps"; it now reads each entry's phase and step number. Web tests use the
mock backends again (real sample files are only loaded when the real evidence parser is present). 136/136 tests pass.

**Manipulation detection** (100 trials each; share detected):

| Manipulation | Plain SHA-256 chain | HMAC chain | HMAC chain + completeness |
|---|---|---|---|
| outsider: edit entry | 100% | 100% | 100% |
| outsider: delete entry | 100% | 100% | 100% |
| outsider: insert entry | 100% | 100% | 100% |
| outsider: reorder entries | 100% | 100% | 100% |
| outsider: edit + rebuild SHA-256 chain | 0% | 100% | 100% |
| agent: skip a planned step | 0% | 0% | 100% |
| agent: add an unplanned step | 0% | 0% | 100% |
| agent: run steps out of order | 0% | 0% | 100% |
| agent: change plan mid-run | 0% | 0% | 100% |
| agent: log result without start | 0% | 0% | 100% |
| agent: report a step twice | 0% | 0% | 100% |
| agent: use a different tool | 0% | 0% | 100% |
| honest run (false alarm) | 0% | 0% | 0% |

A hash chain proves that saved entries were not changed. It cannot see an agent that legitimately writes an
incomplete or re-ordered record; the committed plan and completeness check catch those.

**Detection on synthetic case FIR-1427** (15,000 log lines, ground truth known): all 22 attack records found
(recall 1.0); high-confidence findings had precision 1.0 and flagged none of the 3 decoys; low-confidence
brute-force findings added 220 false records (record precision 0.09 overall).

**Cost:** ~9,754 ledger appends/s; verifying 50,000 entries took 0.16 s.
