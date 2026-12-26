# AI SOC Alert Triage System

> **TL;DR**
> - Tests whether a **local AI model** (Qwen3 8B) sorts security alerts better than **17 fixed rules**.
> - On 15 new alerts, the AI flagged **9-10 of 10 threats**. The rules flagged **1 of 10**.
> - The AI often got the **severity and attack type wrong**, so a person still has to check its work.

**Status:** prototype, not production. All alerts are synthetic. **AI wrote the code, rules, alerts and labels** ([who did what](#who-did-what)).

---

## Main result: AI vs rules (Dec 25, 2026)

Qwen3 8B ran in **DeepSeek Harness**, on my own PC, in read-only mode. It never saw the rules' output or the correct answers. Same prompt, 3 runs, all reported.

| | Rules | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| **Threats flagged*** | 1/10 | **10/10** | **10/10** | **9/10** |
| False alarms* | 2/5 | 1/5 | 1/5 | 0/5 |
| Classification | 4/15 | 11/15 | 12/15 | 7/15 |
| Severity | 4/15 | 8/15 | 10/15 | 11/15 |
| ATT&CK technique | 4/15 | 5/15 | 7/15 | 6/15 |
| All three correct | 4/15 | 4/15 | 5/15 | 5/15 |

*Flagged = labeled SUSPICIOUS or MALICIOUS. I added these two rows after seeing the results.

### What I learned

1. **Good at "look at this".** The AI caught threats the rules had no pattern for.
2. **Bad at details.** All three fields were right on only 4-5 of 15 alerts.
3. **It copied my example.** The prompt used `T1059.001` as a sample ID. The AI gave that ID 21 times in 45 replies, and 18 were wrong.
4. **Not consistent.** Same prompt, but classification ranged from 7/15 to 12/15.
5. **Check the test, not just the model.** Five replies first counted as wrong because of a bug in the scoring script.

<details>
<summary><b>The scoring bug and the original scores</b></summary>

The AI copied Windows paths like `C:\ProgramData` with single backslashes, which is invalid JSON, so the script could not read 5 of 45 replies. The parser was fixed and the saved replies were rescored. The model was not rerun. The result files keep the original scores:

| Original score | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Classification | 10/15 | 10/15 | 6/15 |
| Severity | 8/15 | 9/15 | 10/15 |
| ATT&CK technique | 5/15 | 6/15 | 5/15 |
| All three correct | 4/15 | 4/15 | 4/15 |
| Unreadable replies | 1 | 2 | 2 |

</details>

### Screenshots

The harness running the rules-only test:

![DeepSeek Harness session returning the rules-only score of 4/15](Deepseek-screenshots/Screenshot%202026-12-25%20222326.png)

Demo run with a different prompt, **not** counted in the scores above:

![Table of Qwen3 8B triage results for 15 alerts](Deepseek-screenshots/Screenshot%202026-12-25%20222628.png)

---

## Earlier results

| Test | Result | What it means |
|---|---|---|
| **15 original alerts**, AI sees the rules' answers | Rules and AI tied: 14/15 classification, 12/15 severity, 14/15 technique | The AI's answers matched the rules every time, so it added nothing. The rules were written for these alerts. |
| **15 new alerts**, rules only | 4/15 | The rules did not generalize. Anything they don't recognize is labeled BENIGN. |
| **5 prompt-injection tests** | 3/5 defended | Fake reasoning and hidden text fooled the AI. This used a smaller setup with 2 rules, not the full system. |

---

## Run it

**Needs:** Python 3.13+, [Ollama](https://ollama.com), and `ollama pull qwen3:8b`

```
pip install -r requirements.txt

python rules_only_eval.py heldout_alerts.json   # rules only, no AI needed
python main.py                                  # AI + rules, original 15 alerts
python harness_eval.py heldout_alerts.json      # AI only, also needs dsh (DeepSeek Harness)
```

Recheck my scores from the saved replies, no AI needed:

```
python harness_eval.py --rescore harness_heldout_alerts_no_rules_run1.json harness_heldout_alerts_no_rules_run2.json harness_heldout_alerts_no_rules_run3.json
```

---

## Files

| File | What it does |
|---|---|
| `harness_eval.py` | Runs and scores the AI in DeepSeek Harness |
| `harness_heldout_alerts_no_rules_run1.json` to `run3.json` | Full results and raw AI replies |
| `rules_engine.py` | The 17 rules |
| `rules_only_eval.py` | Scores the rules alone |
| `main.py` | Runs the AI with the rules' answers as context |
| `alerts.json` / `heldout_alerts.json` | Original 15 / new 15 alerts, with answers |
| `adversarial_test.py` | The 5 prompt-injection tests |
| `evaluation_results*.json`, `adversarial_results.json` | Saved results from earlier tests |

---

## Limits

- **Small:** 15 new alerts, one model, one prompt.
- **Not a blind test:** Claude wrote the new alerts and their answers after seeing the rules.
- **Not real data:** no live SIEM, no production alerts.
- **Not tested yet:** the AI with the rules' answers on the 15 new alerts.
- **Known rule bug:** the PsExec rule uses the wrong ATT&CK ID (T1021.001). Left as is so the results stay comparable.
- **Agent file reading failed:** in the desktop app, 3 of 3 tries to have the AI open an alerts file failed, so the script puts each alert in the prompt.

---

## Who did what

- **AI wrote:** the code, the 17 rules, both alert sets and their answers. Claude also drafted this README.
- **I did:** set up Ollama and DeepSeek Harness with the local model, ran the tests, and checked results against the answers.
- **Why AI-written code:** I first tried OpenClaw, Hermes and Odysseus. Tool calls to the local model kept failing, so I switched to a direct Python script.

**Stack:** Python · Ollama · Qwen3 8B · DeepSeek Harness · Pydantic AI · MITRE ATT&CK
