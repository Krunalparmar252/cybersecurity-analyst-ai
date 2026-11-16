# Evaluation metrics

Mode: **offline (deterministic fallback)**. Match key: file + line + rule_id against `ground_truth.json`.

| App | GT | Recall before | Recall after | FP rate before | FP rate after | Patch validity | Run time |
|---|---|---|---|---|---|---|---|
| demo_app | 14 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (4/4) | 1.717s |
| demo_app_jsts | 14 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (3/3) | 0.956s |
| demo_app_phase1 | 6 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (1/1) | 0.688s |
| demo_app_phase1_jsts | 9 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (1/1) | 1.176s |
| demo_app_phase2 | 12 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (6/6) | 1.978s |
| demo_app_phase2_jsts | 12 | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% (10/10) | 5.49s |

## Detail

### demo_app
- Candidates before REASON: 14 (TP 14, FP 0)
- Confirmed after REASON: 14 (TP 14, FP 0); rejected by REASON: 0
- Patches: 4 proposed, 4 accepted; 10 confirmed findings have no auto-patch; 6 routed to manual review
- Analysis tiers: {'T4_MANUAL_REVIEW': 6, 'T3_DETERMINISTIC': 8}

### demo_app_jsts
- Candidates before REASON: 14 (TP 14, FP 0)
- Confirmed after REASON: 14 (TP 14, FP 0); rejected by REASON: 0
- Patches: 3 proposed, 3 accepted; 11 confirmed findings have no auto-patch; 11 routed to manual review
- Analysis tiers: {'T3_DETERMINISTIC': 3, 'T4_MANUAL_REVIEW': 11}

### demo_app_phase1
- Candidates before REASON: 6 (TP 6, FP 0)
- Confirmed after REASON: 6 (TP 6, FP 0); rejected by REASON: 0
- Patches: 1 proposed, 1 accepted; 5 confirmed findings have no auto-patch; 3 routed to manual review
- Analysis tiers: {'T3_DETERMINISTIC': 3, 'T4_MANUAL_REVIEW': 3}

### demo_app_phase1_jsts
- Candidates before REASON: 9 (TP 9, FP 0)
- Confirmed after REASON: 9 (TP 9, FP 0); rejected by REASON: 0
- Patches: 1 proposed, 1 accepted; 8 confirmed findings have no auto-patch; 6 routed to manual review
- Analysis tiers: {'T4_MANUAL_REVIEW': 6, 'T3_DETERMINISTIC': 3}

### demo_app_phase2
- Candidates before REASON: 12 (TP 12, FP 0)
- Confirmed after REASON: 12 (TP 12, FP 0); rejected by REASON: 0
- Patches: 6 proposed, 6 accepted; 6 confirmed findings have no auto-patch; 4 routed to manual review
- Analysis tiers: {'T4_MANUAL_REVIEW': 4, 'T3_DETERMINISTIC': 8}

### demo_app_phase2_jsts
- Candidates before REASON: 12 (TP 12, FP 0)
- Confirmed after REASON: 12 (TP 12, FP 0); rejected by REASON: 0
- Patches: 10 proposed, 10 accepted; 2 confirmed findings have no auto-patch; 2 routed to manual review
- Analysis tiers: {'T4_MANUAL_REVIEW': 2, 'T3_DETERMINISTIC': 10}

## How to read these numbers

- The demo apps were written alongside the rules, and ground truth is exactly the seeded set. Recall here shows the rules detect what they were built to detect; it is **not** a measure of generalisation to unseen code.
- The demo apps contain no benign look-alikes that trigger a rule, so the false-positive rate is trivially 0% before and after REASON. REASON's false-positive filtering is therefore **not exercised** by this data.
- In offline mode REASON is the deterministic fallback, which confirms every candidate by re-running the rule. It cannot reject anything, so before/after is identical by construction. Run with `--live` (needs `GROQ_API_KEY`) for LLM-based confirmation.
- Patch validity counts only patches the pipeline actually proposed; findings with no patch are listed separately rather than counted as failures or successes.
