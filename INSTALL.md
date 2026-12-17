# Installation & Verification Guide

## Requirements

- **Python:** 3.10 or newer
- **Dependency:** `cryptography>=41.0.0` (standard Ed25519 primitives; all other functionality uses Python's standard library + SQLite)
- **Hardware:** A consumer laptop for deterministic tools and mesh workflows. Local language-model hardware depends on the model; installing dependencies or weights may require an internet connection.

## Install from Source

```bash
cd openline-independent-frontier-stack
python3 -m pip install -e .
```

To run without installing into a virtual environment, set `PYTHONPATH=src`:

```bash
PYTHONPATH=src python3 -m openline_ifs.cli demo
```

## Verify Installation

1. **Run the full test suite (normal and optimized bytecode modes):**
   ```bash
   python3 -m unittest discover -s tests -v
   python3 -O -m unittest discover -s tests -v
   ```
2. **Run the zero-spend end-to-end demonstration:**
   ```bash
   openline-ifs demo
   ```
3. **Run the offline simulation and local-process mesh benchmarks:**
   ```bash
   python3 benchmarks/run_all.py
   ```
4. **Verify node receipts with the standalone zero-engine-import verifier:**
   ```bash
   openline-ifs init --state-dir /tmp/test_node --node-id verifier-check
   python3 verify_receipts.py --state-dir /tmp/test_node
   ```

## Optional Local Model Runtime (Ollama)

To dispatch prompts to a locally hosted open-weight model on loopback (`http://127.0.0.1:11434`):

```python
from openline_ifs.adapters import OllamaAdapter
from openline_ifs.budget import BudgetGovernor

budget = BudgetGovernor("budget.sqlite", max_compute_units=100.0)
adapter = OllamaAdapter(base_url="http://127.0.0.1:11434", model_name="llama3.2")
resp = adapter.execute({"prompt": "Summarize the experiment."}, budget)
```

Nonlocal HTTP endpoints (such as remote OpenAI-compatible servers) are blocked by default (`allow_nonlocal_dispatch=False`) before any network probe. To use an authorized nonlocal endpoint, explicitly set `allow_nonlocal_dispatch=True` (and `allow_paid_dispatch=True` plus `max_spend_usd` if the endpoint has non-zero cost) on `BudgetGovernor`. Reservations are configured estimates and cannot guarantee a third-party provider's final bill. Never connect a paid endpoint for the zero-spend demo.
