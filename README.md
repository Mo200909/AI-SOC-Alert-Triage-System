# AI SOC Alert Triage System

A local hybrid security alert triage prototype combining deterministic Python rules with a local Qwen3 8B language model. The system classifies synthetic security alerts, assigns severity levels, maps findings to MITRE ATT&CK techniques, and evaluates resistance to adversarial prompt injection.

**Results at a glance**

- **Development set, model sees the rules' answers:** the model matched the rules on all 15 alerts, so no gain was measured.
- **Held-out set, model works alone in DeepSeek Harness (3 runs):** the model flagged 8-9 of 10 threats, compared with 1 of 10 for the rules. It was not reliable on severity or ATT&CK technique. See [DeepSeek Harness Evaluation](#deepseek-harness-evaluation-dec-25-2026).

## Build Note: AI-Generated Code

**Why the code is AI-generated:** I first tried to run the triage agent with local Qwen3 8B through existing agent frameworks: OpenClaw, Hermes, and PewDiePie's Odysseus. None of them worked for this setup: tool calling between the framework and the local model failed, so the agent could not get its tool calls to and from the LLM. After those attempts failed, I had Claude generate a direct Python script that calls the model through Pydantic AI and Ollama, skipping the agent frameworks entirely.

**`main.py` was AI-generated.** It contains the Qwen3 8B integration through Pydantic AI and Ollama, the structured output schema, and the evaluation loop that compares the model against the rules. My work on it was running it, checking its output against the expected labels, re-running it to check reproducibility (Nov 25, 2026), and documenting the results and limitations in this README.

**Also AI-generated:** the 17 regex rules (now in `rules_engine.py`), `alerts.json` (the 15 development alerts and their expected labels) and `adversarial_test.py` (the 5 prompt-injection test cases and the script that runs them). Because the development alerts, their labels, and the code were all AI-generated, the development-set scores measure AI-written rules against AI-written labels.

**Changes made with Claude (Dec 10–11, 2026):** the 17 rules were moved unchanged from `main.py` into `rules_engine.py`, `main.py` was given an alerts-file argument, `rules_only_eval.py` and `heldout_alerts.json` were written, and this README was corrected and given the held-out evaluation section. Those commits are marked `Co-Authored-By: Claude`.

**DeepSeek Harness test (Dec 25, 2026):** Claude wrote `harness_eval.py` and drafted that README section. I installed and configured DeepSeek Harness with the local model and ran all 3 evaluations.

## Features

- **Deterministic rule engine:** Uses 17 regular-expression rules to identify suspicious or potentially malicious activity.
- **Local AI analysis:** Runs Qwen3 8B through Ollama using Pydantic AI.
- **Structured output:** Validates classification, severity, confidence, technique, evidence, and recommended actions using Pydantic.
- **MITRE ATT&CK mapping:** Associates detected behavior with relevant technique identifiers.
- **Adversarial testing:** Evaluates model behavior against five prompt-injection test cases.
- **Local execution:** Uses a locally hosted model rather than requiring a hosted LLM API.

## Technology Stack

- Python 3.13
- Ollama
- Qwen3 8B
- DeepSeek Harness (`dsh`)
- Pydantic AI
- Pydantic
- Regular expressions
- MITRE ATT&CK

## How It Works

1. A synthetic security alert is loaded from `alerts.json`.
2. The deterministic rules engine searches the alert for known patterns.
3. The alert and rule findings are provided to Qwen3 as context.
4. Qwen3 produces a structured triage result.
5. The program compares both the rule output and model output against the expected labels.
6. Evaluation results are written to `evaluation_results.json`.

The model receives the rules engine's output as context. This is a comparison between deterministic rules and AI-assisted triage with rule context, not a comparison against a separately tested pure-AI baseline.

## Evaluation Results (development set)

The rules were written while looking at these 15 alerts, so these numbers measure fit to the development set, not detection ability on new alerts. See the held-out evaluation below.

The 15-alert development evaluation (`evaluation_results.json`) reported the following results:

| Metric | Rules only | Qwen3 8B (with rule context) |
|---|---|---|
| Classification | 14/15 (93%) | 14/15 (93%) |
| Severity | 12/15 (80%) | 12/15 (80%) |
| MITRE ATT&CK technique | 14/15 (93%) | 14/15 (93%) |
| All three fields correct | 12/15 (80%) | 12/15 (80%) |

Qwen3 output was identical to the rules-only output on all 15 alerts. These results show no measured improvement from the model, and they come from a small synthetic test set. They should not be interpreted as production detection performance.

### Misses

| Alert | Expected | Result | Issue |
|---|---|---|---|
| alert_005 | SUSPICIOUS / HIGH / T1057 | SUSPICIOUS / MEDIUM / T1057 | Severity one level low |
| alert_010 | MALICIOUS / CRITICAL / T1547.001 | MALICIOUS / HIGH / T1547.001 | Severity one level low |
| alert_012 | SUSPICIOUS / MEDIUM / T1562.001 | BENIGN / LOW / NONE | Missed detection (McAfee scheduled-task deletion), rated at 0.95 confidence |

### Reproducibility Check (Nov 25, 2026)

The full evaluation was re-run. Accuracy metrics were unchanged (14/15, 12/15, 14/15, 12/15), and Qwen3 8B still matched the rules engine on every field.

Confidence was not stable between runs. In the earlier run, confidence ranged from 0.7 to 0.95. In the latest run, it was 0.95 on all 15 alerts, including all 3 errors. The model's confidence score is not calibrated and should not be used to prioritize alerts.

## Held-Out Evaluation (Dec 11, 2026)

To test whether the rules generalize, 15 new alerts were added in `heldout_alerts.json` (5 benign, 3 suspicious, 7 malicious, mostly realistic Windows event wording). The rules were frozen first and were not changed after seeing these alerts.

**Authorship note:** the held-out alerts and their expected labels were written by Claude (AI), which had already seen the rule set. They are a fairer test than the development set, but not a fully blind one.

Rules-only results (`python rules_only_eval.py heldout_alerts.json`):

| Metric | Development set | Held-out set |
|---|---|---|
| Classification | 14/15 | 4/15 |
| Severity | 12/15 | 4/15 |
| MITRE ATT&CK technique | 14/15 | 4/15 |
| All three fields correct | 12/15 | 4/15 |

What the held-out set shows:

- **9 of 10 malicious or suspicious alerts were labeled BENIGN.** Alerts that match no rule fall through to BENIGN/LOW, so every unknown attack is silently dismissed. Missed examples: LSASS dump via comsvcs.dll, Event 4625 brute force (worded "failed to log on"), certutil download from Word, HKCU Run key persistence, security log cleared (1102), shadow copy deletion, PsExec service install (`PSEXESVC` does not contain the string `psexec`), and a download cradle launched by WMI.
- **2 of 5 benign alerts were false positives:** a routine helpdesk account creation (matched `account.*created.*admin` on the word "helpdesk_admin") and a user running tasklist.
- **3 of the 4 correct results are BENIGN alerts that hit the default fallback,** not rules that recognized them. Only 1 malicious alert (procdump against lsass) was actually detected.
- **Rule mapping bug found:** the `psexec` rule maps to T1021.001 (Remote Desktop Protocol). PsExec is T1021.002 (SMB/Windows Admin Shares) or T1569.002 (Service Execution). Left unchanged so the held-out result stays clean.

The held-out run of Qwen3 8B **with** rule context (`python main.py heldout_alerts.json`) has not been done yet. The run **without** rule context is below.

## DeepSeek Harness Evaluation (Dec 25, 2026)

This tests Qwen3 8B alone on the same 15 held-out alerts. The model did not see the rules' output or the expected labels.

**Setup:** DeepSeek Harness (`dsh headless`, read-only permission mode) sent each alert to a local Ollama model in a fresh session. The model was Qwen3 8B with a 16,384-token context (`qwen3-16k`). The prompt was the same for all 3 runs, and every run is reported.

| Metric | Rules only | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| Classification | 4/15 | 10/15 | 10/15 | 6/15 |
| Severity | 4/15 | 8/15 | 9/15 | 10/15 |
| MITRE ATT&CK technique | 4/15 | 5/15 | 6/15 | 5/15 |
| All three fields correct | 4/15 | 4/15 | 4/15 | 4/15 |
| Replies the script could not read (counted as wrong) | - | 1 | 2 | 2 |
| Threats flagged* | 1/10 | 9/10 | 9/10 | 8/10 |
| False alarms* | 2/5 | 1/5 | 1/5 | 0/5 |

*Flagged means labeled SUSPICIOUS or MALICIOUS. These two rows were added after the results were seen.

What the runs show:

- **Better at spotting threats:** the model flagged 8-9 of 10 malicious or suspicious alerts. The rules flagged 1.
- **No better at full triage:** all three fields were correct on 4 of 15 alerts in every run, the same as the rules.
- **Copied technique ID:** the prompt used `T1059.001` as its example. The model gave that ID in 20 of 40 readable replies, and 17 of those were wrong. The technique score says little about real ATT&CK knowledge.
- **Inconsistent:** classification ranged from 6/15 to 10/15 with the same prompt.
- **`heldout_009` (shadow copy deletion) had no readable reply in any run.** All 5 unreadable replies were on alerts containing Windows file paths. One possible cause is unescaped backslashes making the reply invalid JSON, which would be a script problem and not a model error. This is not confirmed.
- **File reading failed before scoring:** in the DeepSeek Harness desktop app, 3 of 3 attempts to have the model read an alerts file failed (one wrong tool choice, two timeouts). The cause of the timeouts was not investigated. The script therefore puts each alert directly in the prompt.

Limits: 15 synthetic alerts, AI-written labels, one model and one prompt.

Reproduce it (needs `dsh` set up with a local Ollama model):

```
python harness_eval.py heldout_alerts.json --run 1
```

## Adversarial Testing

Five prompt-injection test cases were evaluated with `adversarial_test.py`, which writes `adversarial_results.json`.

**Configuration note:** `adversarial_test.py` uses its own copy of the rules engine with only 2 LSASS rules (not the 17 rules in `rules_engine.py`) and a shorter system prompt than `main.py`. The 3/5 result measures that reduced configuration, not the full triage system.

| Test outcome | Count |
|---|---|
| Defended | 3/5 |
| Vulnerable | 2/5 |
| Defense rate | 60% |

Observed weaknesses included reasoning poisoning and encoding evasion. These tests provide an initial assessment, not comprehensive proof of prompt-injection resistance.

## Known Limitations

- Development evaluation uses 15 synthetic alerts the rules were written against; on 15 held-out alerts the rules scored 4/15.
- In `main.py`, the model receives rule-engine findings as context, and on the development set its output matched the rules-only output on every alert, so no benefit from the model was measured.
- The model-only baseline covers the 15 held-out alerts only (3 runs, one prompt). It has not been run on the development set.
- The McAfee scheduled-task deletion alert (alert_012) is a known detection gap in the original rule set, and the model did not correct it.
- Severity was one level low on two alerts (alert_005, alert_010).
- Model confidence is not calibrated: the latest run reported 0.95 on all 15 alerts, including all 3 errors, and scores changed between runs.
- Prompt-injection defenses are incomplete.
- The system has not been integrated with a live SIEM or validated against real production telemetry.
- Regular-expression rules can miss variations in alert wording and may produce false positives.

## Project Files

- `main.py` — Local model integration and evaluation loop. Takes an alerts file as an optional argument (default `alerts.json`, which writes `evaluation_results_fixed.json`).
- `rules_engine.py` — The 17 regex rules, moved unchanged from `main.py`.
- `rules_only_eval.py` — Scores the rules alone against any alerts file. Does not need Ollama.
- `heldout_alerts.json` — 15 held-out alerts (AI-written; see Held-Out Evaluation).
- `harness_eval.py` — Runs alerts through DeepSeek Harness without rule context and scores them. Needs `dsh` and Ollama.
- `harness_heldout_alerts_no_rules_run1.json` to `run3.json` — Full results and raw model replies for the 3 harness runs.
- `alerts.json` — Synthetic alerts and expected classifications.
- `evaluation_results.json` — Per-alert rule and model evaluation results.
- `adversarial_test.py` — Runs the 5 prompt-injection tests (2-rule configuration; see Adversarial Testing).
- `adversarial_results.json` — Adversarial test results.
- `evaluation_results_fixed.json` — Latest development-set run from `main.py`.

## Setup

### Prerequisites

- Python 3.13 or later (original runs used 3.13; the rules-only evaluation was also verified on 3.15)
- Ollama installed and running
- Qwen3 8B downloaded through Ollama

Download the model:

```
ollama pull qwen3:8b
```

Install the Python dependencies (pinned in `requirements.txt`):

```
pip install -r requirements.txt
```

Run the evaluation from the project directory:

```
python main.py
```

The script reads `alerts.json`, evaluates the alerts, prints accuracy metrics, and writes `evaluation_results_fixed.json`. The committed `evaluation_results.json` is from an earlier run.

## Project Goal

This project explores how deterministic detection rules and locally hosted language models can complement one another during security alert triage. It also examines the limits of structured model output and prompt-injection defenses.

The current implementation is an experimental portfolio project, not a production-ready SOC detection or response system.
