# Model integration

How detection providers fit into PhishGuard, and what changes when a trained
model arrives. For the data and artifact contract a model trainer has to meet,
see [ML_TRAINING_HANDOVER.md](ML_TRAINING_HANDOVER.md). The ML training kit
(`scripts/build_ml_training_kit.py`) carries the full contract as
`MODEL_INTEGRATION_SPEC.md`.

## Current state

No model is shipped or trained. Every verdict comes from the heuristic provider,
and the console, the API (`GET /api/v1/models/status`) and every verdict say so:
`detection_mode: "heuristic"`, `score_type: "heuristic_score"`, and the status
text **"Not trained — heuristic protection active."**

## Detection modes

| Mode | Provider | Score | Where it can run |
|---|---|---|---|
| `heuristic` | `HeuristicDetectionProvider` | `heuristic_score`: sum of rule weights clamped to 0–100. Not a probability. | Always; it is the default and the fallback |
| `trained_model` | `SklearnDetectionProvider` | `model_probability`: `predict_proba` for class 1, × 100. Calibrated only if the trainer calibrated it. | After an administrator activates a validated model |
| `test_mock` | `MockDetectionProvider` | `mock_score`: a fixed test value | Only when `PHISHGUARD_ENV=test` **and** `PHISHGUARD_ALLOW_MOCK_PROVIDER=true`. Settings refuse to load if the mock is enabled in production. |

Every verdict carries `detection_mode`, `score_type`, `model_version` and
`explanation_method`, and the console and the extension's warning page show the
mode in words, so a heuristic score is never presented as a model probability.

## The provider interface

`detection/phishguard_detection/providers/base.py`:

```python
class DetectionProvider(ABC):
    mode: DetectionMode

    @property
    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def predict(self, features: FeatureSet, thresholds: Thresholds) -> ProviderResult: ...
```

`ProviderResult` holds `prediction` (`phishing`, `benign` or `unknown`),
`risk_score` (0–100 or `None`), `score_type`, `risk_level`, `explanations`
(each with `feature`, `value`, `contribution`, `explanation`),
`explanation_method`, `model_version`, `detection_mode`, `latency_ms` and
`summary`.

Providers receive a finished `FeatureSet`. They never see the network and never
fetch the URL. Policy (admin lists, threat feeds) is applied afterwards by the
backend's checker, so a provider only answers "how risky do these features look".

## How the backend picks a provider

`backend/app/services/model_registry.py`, `ProviderManager.current()`:

1. If no model row is active, use heuristics.
2. If one is active, load it with `SklearnDetectionProvider.from_directory()`,
   which re-reads the manifest, re-checks the SHA-256 and loads the skops file
   with trusted types only.
3. If loading fails, log the error, use heuristics, and set the status text to
   "Active model X failed to load (...); heuristic protection active."

The loaded provider is cached in the process. Activation, rollback and
deactivation invalidate it and clear the decision cache in Redis, so the next
check uses the new provider.

The thresholds used depend on the mode: heuristic 30/60 and model 50/80 by
default, both editable in Settings.

## Model lifecycle

| Step | Console | API | CLI |
|---|---|---|---|
| Register | Models → Scan for models | `POST /api/v1/models/scan` (admin) | `phishguard register-models` |
| Inspect | Models page | `GET /api/v1/models`, `GET /api/v1/models/status` | — |
| Activate | Tick the confirmation, Activate | `POST /api/v1/models/{id}/activate` with `{"confirm": true}` (admin) | — |
| Roll back | Roll back | `POST /api/v1/models/{id}/rollback` (admin) | — |
| Use heuristics | Use heuristic rules | `POST /api/v1/models/deactivate` (admin) | — |

Activation refuses with `400 confirmation_required` without the confirmation,
`422 model_invalid` if validation fails, `422 metrics_required` if the
manifest's metrics or methodology are missing or out of range, and
`409 already_active`. Every lifecycle action is written to the audit log.

Rollback is allowed only on the active model. It reactivates the model that was
active before it if that one still validates; otherwise it returns to
heuristics.

## Adding a provider for another library

The server loads only scikit-learn estimators from skops files. Supporting, say,
ONNX or XGBoost needs code, not configuration:

1. Write a provider class implementing `DetectionProvider`, with
   `mode = DetectionMode.TRAINED_MODEL`, that loads its artifact without
   executing untrusted code (no pickle) and checks the manifest's SHA-256 first.
   `providers/artifacts.py` has the manifest reader and path checks to reuse.
2. Choose the provider by the manifest's `algorithm` or artifact extension in
   `ProviderManager.current()` and in `register_model()`, which today assume
   skops.
3. Return probabilities for the phishing class in 0–1, report
   `score_type = MODEL_PROBABILITY`, and give per-feature explanations or say
   plainly that they are global.
4. Add tests next to `detection/tests/test_heuristics_and_providers.py` and the
   backend model tests, including a refused tampered artifact.

## Retraining hooks

Console → Retraining prepares a dataset export from approved feedback (and,
optionally, threat-feed URLs). It does not train. The job status stays
**"Training not configured"** unless `PHISHGUARD_TRAINING_COMMAND` is set; even
then the produced model still goes through scan, review and activation by an
administrator. Nothing is ever activated automatically.

`phishguard-pipeline train` is a placeholder that prints that training is not
configured.
