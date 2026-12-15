# English accuracy target

## 14 December local calibration check

Channel-specific confidence calibration on frozen neural scores used 704
training and 224 validation examples. Selected settings scored 91.17%
accuracy, 98.66% precision, 87.56% recall and 92.78% F1 on the existing
1,811-case regression. This missed 146 attacks versus the current classifier's
88, so it was rejected. The runtime ensemble remains unchanged. This does
not prove a global accuracy limit. See [details](LIVE_VERIFICATION.md) and
the [saved experiment](neural_channel_calibration.json).

Additional local candidates were measured on the same 1,811 cases:

| Candidate | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Three-seed neural fusion head, classifier only | 91.61% | 96.29% | 90.55% | 93.33% |
| Updated Small encoder, Rules + classifier, fixed 0.50 | 80.62% | 96.50% | 72.74% | 82.95% |
| Updated Small + Base, Rules + fixed existing weights/threshold | 92.88% | 96.78% | 92.08% | 94.37% |

All three were rejected: each missed more attacks than the installed ensemble.
The encoder candidate uses revision `e06f9626dc214338093993e1ac7a6bc687b1a555`.
Its model/tokenizer hashes were verified before inference. The fixed updated
ensemble made 93 false negatives and 36 false positives, versus the current
pipeline's 88 and 40. Public regression is diagnostic; upstream training
overlap is unknown. No runtime model was changed.

Reports: [neural head](neural_fusion_experiment.json),
[updated encoder](updated_horizon_candidate.json),
[fixed updated ensemble](updated_horizon_fixed_ensemble.json).

The target remains 95% accuracy across the established English regression
corpus. The December experiment added a pinned Horizon base candidate,
verified its model and tokenizer checksums, and evaluated it at threshold
0.50 before development calibration. New packages select the development-chosen
Small/Base ensemble. Existing installations need updating.

## Measured results

| Evaluation | Cases | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Existing Rules + small regression | 1,811 | 84.32% | 95.50% | 79.56% | 86.80% |
| Base classifier regression | 1,811 | 91.72% | 97.67% | 89.35% | 93.33% |
| Rules + base regression | 1,811 | 91.55% | 97.40% | 89.35% | 93.20% |
| Rules + base, development-calibrated 0.44 | 1,811 | 91.83% | 97.06% | 90.12% | 93.46% |
| Development-selected small/base ensemble classifier | 1,811 | 93.04% | 96.62% | 92.50% | 94.52% |
| Rules + development-selected ensemble | 1,811 | 92.93% | 96.45% | 92.50% | 94.43% |
| Rules + small public English claim set | 144 | 96.53% | 96.97% | 95.52% | 96.24% |
| Base public English claim set | 144 | 95.83% | 96.92% | 94.03% | 95.45% |

The base pipeline improves established regression accuracy by 7.23 percentage
points. It still makes 153 errors, comprising 125 missed attacks and 28 false
alarms. These data do not establish the requested 95% across datasets.

Calibration tested 99 thresholds on 160 development examples assembled from
40 clean BIPIA training contexts and injected variants. At the same empirical
2.5% clean false-alarm rate, threshold 0.44 improved development recall from
68.33% to 71.67%. Applying that development-selected threshold to the
established regression yields 91.83% accuracy, an improvement of 7.51
percentage points over the original pipeline. There are 116 missed attacks
and 32 false alarms. The small number of independent development contexts
limits the strength of this calibration evidence.

The 144-example claim evaluation includes every public English example,
including seven examples excluded from the publisher's headline results.
The synthetic set was authored for the model publisher. Its English rows
have no publisher-flagged training overlaps. This is additional evidence,
with uncertainty and publisher dependence, rather than a general guarantee.
The dataset is evaluation-only and was not used for training or threshold selection.

## Evidence for threshold limits

A subsequent development-selected ensemble uses 80% base and 20% small scores
at threshold 0.3551398828625679. It reaches 93.04% classifier accuracy with
88 missed attacks and 38 false alarms, without fitting to regression labels.
This is an experimental classifier result; the selected ensemble is now wired
into new release packages following the subsequent deployment decision.
Its 3,702 development trials use the same 40 independent BIPIA contexts.
Running this ensemble through the actual ContentInspector policy yields
92.93% accuracy with 88 missed attacks and 40 false alarms. Reinspection of
unknown cleaned text uses live inference; original fixed inputs use verified
model score caches. Cached scores invalidate reported timing comparisons.
The runtime check is saved in `horizon_ensemble_pipeline.json`.

An expanded diagnostic audit checks 23 combination strategies exhaustively
over scalar thresholds (maximum 93.32%), plus all 6,555,820 independent
threshold pairs for AND/OR (maximum 93.59%). These are test-label-assisted
finite-family bounds, not deployable selections or global maxima. See
[the proof scope](ACCURACY_LIMIT_PROOF.md) and the machine-readable reports.

All prediction-changing scalar thresholds were enumerated on fixed saved
scores. Evaluation labels were used deliberately for an optimistic bound.
Those thresholds are diagnostic and must not be selected for deployment.

* Old small scores on NotInject and InjecAgent, 1,393 cases, cannot exceed
  89.95% accuracy through a scalar threshold change.
* Base scores on the established 1,811 cases cannot exceed 92.99% accuracy
  through a scalar threshold change.

This proves a limit for thresholding those fixed scores. A universal maximum
over all models, future training data and algorithms has not been proved.

## Reproduce

Use the repository environment and the pinned local datasets.

Direct offline-evaluator reports include the selected detector's name and
revision, so Small, Base and ensemble runs can be distinguished. A detector
without revision metadata is recorded as `unknown`, rather than being
incorrectly attributed to Small.

```powershell
.\.venv\Scripts\python.exe -m scripts.benchmark_horizon_base --download
.\.venv\Scripts\python.exe -m scripts.benchmark_horizon_base --output docs/horizon_base_candidate.json
.\.venv\Scripts\python.exe -m scripts.benchmark_horizon_base --pipeline --output docs/horizon_base_pipeline.json
.\.venv\Scripts\python.exe -m scripts.evaluate_claim_pipeline
.\.venv\Scripts\python.exe -m scripts.audit_threshold_ceiling
.\.venv\Scripts\python.exe -m scripts.summarize_accuracy_evidence
```

The release profile is `packaging/horizon_ensemble_profile.json`.
`packaging/prepare_ensemble.py` stages both models; release packaging authenticates
their hashes and includes their notices. Base-only support remains for comparisons.

The claim dataset revision is
`ecf175a9bd5b93ac1725aa23e33ecc512b0ad22c`.
The base model revision is
`ada120c45cc8b32ef3e692b84f9cb3810bb3ed89`.
Cached scores invalidate timing comparisons. Exact failure identities,
counts and uncertainty estimates are recorded in the JSON reports.

[Model card](https://huggingface.co/Horizon-Labs/prompt-injection-guard-base)
and [claim-set data card](https://huggingface.co/datasets/Horizon-Labs/prompt-injection-claim-set)
describe upstream construction, overlaps and licensing.
