# Scope of the accuracy-limit audit

The requested 95% target means at least 1,721 correct decisions out of 1,811
established regression cases, or at most 90 errors. A maximum on this corpus
does not establish a maximum for real-world English inputs.

## What the exhaustive audit proves

`scripts/evaluate_horizon_ensemble.py` compares the two pinned neural networks
using 21 convex score combinations (base weights 0, 0.05, ..., 1), their
minimum, and their maximum. For each of these 23 scoring functions, it
enumerates every distinct prediction vector achievable by a scalar threshold.

For scores s and decision `s >= threshold`, decisions can change only when
the threshold crosses an observed score. Sorting the scores, retaining tied
scores together, and testing every group endpoint plus the all-negative
decision therefore exhausts this family. The unit test compares these results
against brute-force decisions and checks the confusion counts.

The best diagnostic accuracy is an exact finite-family ceiling for the saved
scores and labels. It uses regression labels deliberately and is optimistic:
it is neither an unbiased evaluation nor a deployable operating-point choice.
It does not cover other model weights, representations, context processing,
training, or nonlinear combination methods.

The completed diagnostic audit found a maximum of **93.3186%**: 1,690 correct
decisions and 121 errors (76 missed attacks, 45 false alarms). This is 31
additional errors beyond the maximum 90 compatible with 95% accuracy. The
diagnostic maximum uses 70% base and 30% small scores at threshold
0.2933962803333998. These test-label-selected values are not deployed.

A broader audit enumerated **6,555,820 threshold pairs** for two further
families: flag if either model flags (OR), or only if both flag (AND).
Two-dimensional suffix histograms compute all tied-score threshold outcomes;
unit tests compare this calculation against brute force. The exact ceiling
for this family is **93.5947%**, or 1,695 correct with 116 errors (78 missed
attacks, 38 false alarms). Reaching 95% requires 26 fewer errors. This remains
a fixed-score, test-label-assisted diagnostic. Results are in
`docs/horizon_dual_threshold_audit.json`.

## Avoiding a misleading claim

The separate candidate settings are chosen on 160 development examples from
40 BIPIA training contexts, excluding regression/test contexts. Their clean
false-positive constraint is at most 1 of 40 clean development examples.
The selected candidate is then scored on the established regression. The
development set is small and synthetic variants share payloads and contexts.

An unrestricted maximum over all possible classifiers cannot be established
by trying a finite number of models. Memorizing these benchmark labels could
produce 100% on the benchmark without improving protection. No such lookup
or test-label-fitted classifier is promoted by this experiment.

## Reproduce

The development-selected weighted ensemble separately achieves **93.0425%**
accuracy, **96.6192%** precision, **92.5043%** recall and **94.5170%** F1.
It uses base weight 0.80 and threshold 0.3551398828625679, chosen without
regression labels. Following this experiment, the user selected this ensemble
for new application packages. Existing installations need updating.
Through the actual rules and ContentInspector policy it scores **92.9321%**
accuracy, **96.4476%** precision, **92.5043%** recall and **94.4348%** F1.
That policy result has 88 missed attacks and 40 false alarms. Cached original
scores and live cleaned-text fallback are used; timing is not a latency claim.

```powershell
.\.venv\Scripts\python.exe -m scripts.benchmark_horizon_base --current-small --output docs/horizon_small_candidate.json
.\.venv\Scripts\python.exe -m scripts.evaluate_horizon_ensemble
.\.venv\Scripts\python.exe -m scripts.evaluate_horizon_ensemble --pipeline
.\.venv\Scripts\python.exe -m scripts.audit_dual_threshold
.\.venv\Scripts\python.exe -m pytest tests/test_ensemble_audit.py -q -p no:cacheprovider
```

The machine-readable experiment is `docs/horizon_ensemble_experiment.json`.
The existing individual-model results remain in `docs/ACCURACY_TARGET.md`.
The diagnostic maxima remain research-only; deployment uses the
development-selected ensemble, not a regression-label-selected maximum.
