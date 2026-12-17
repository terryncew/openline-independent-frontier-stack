"""Modular, provider-independent ModelAdapter implementations (C002 hardened).

Security & budget invariants:
- Nonlocal network adapters (`is_local=False` or non-loopback `base_url`) are
  blocked BEFORE any network probe (`GET /models`, `GET /api/tags`) or `POST`
  unless `BudgetGovernor.allow_nonlocal_dispatch` is explicitly `True`.
- Paid adapters (`cost_usd_per_call > 0`) are additionally blocked unless
  `BudgetGovernor.allow_paid_dispatch` is explicitly `True`.
- Missing usage metadata from HTTP endpoints conservatively holds worst-case
  reserved CU and USD rather than settling at zero.
"""
from __future__ import annotations

import json
import random
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from .budget import BudgetGovernor, BudgetReservation
from .verifiers import safe_eval_math

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _open_http(req, *, timeout):
    # Never let environment proxies or redirects silently extend the approved destination.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(req, timeout=timeout)



def is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in LOOPBACK_HOSTS
    except Exception:
        return False


class AdapterError(Exception):
    """Base error for model adapter failures."""


class ProviderUnavailable(AdapterError):
    """Raised when a model provider is offline, unreachable, or rate-limited."""


@dataclass(frozen=True)
class AdapterCapabilities:
    adapter_id: str
    provider: str  # local-deterministic, ollama, openai-compatible, calibrated-sim
    tier: str  # tool, small-local, medium-local, frontier-commercial
    cost_cu_per_call: float
    cost_usd_per_call: float
    is_local: bool
    supports_structured_json: bool = True
    max_context_tokens: int = 8192


@dataclass
class AdapterResponse:
    adapter_id: str
    output: dict[str, Any]
    actual_cu: float | None
    actual_usd: float | None
    latency_ms: float
    raw_text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class ModelAdapter(ABC):
    """Provider-independent interface for all AI models and deterministic solvers."""

    @property
    @abstractmethod
    def capabilities(self) -> AdapterCapabilities:
        ...

    @abstractmethod
    def is_available(self) -> bool:
        ...

    @abstractmethod
    def _invoke(self, task: dict[str, Any], *, max_tokens: int = 4096) -> AdapterResponse:
        ...

    def execute(self, task: dict[str, Any], budget: BudgetGovernor) -> AdapterResponse:
        """Enforce nonlocal/paid/size policy BEFORE any probe, reserve budget, invoke, and settle."""
        caps = self.capabilities
        prompt_text = str(task.get("prompt") or "")
        prompt_chars = len(prompt_text) if prompt_text else len(json.dumps(task))

        # 1. Fail-closed policy check BEFORE is_available() so zero outbound probes fire!
        budget.check_dispatch_policy(
            adapter_id=caps.adapter_id,
            is_local=caps.is_local,
            worst_case_usd=caps.cost_usd_per_call,
            prompt_chars=prompt_chars,
        )

        # 2. Reserve budget before probing or invoking
        res: BudgetReservation = budget.reserve(
            adapter_id=caps.adapter_id,
            worst_case_cu=caps.cost_cu_per_call,
            worst_case_usd=caps.cost_usd_per_call,
            is_local=caps.is_local,
            prompt_chars=prompt_chars,
        )

        if not self.is_available():
            budget.release(res, reason="adapter_unavailable")
            raise ProviderUnavailable(f"Adapter unavailable: {caps.adapter_id}")

        t0 = time.perf_counter()
        try:
            resp = self._invoke(task, max_tokens=budget.max_tokens)
        except ProviderUnavailable:
            budget.settle(res, actual_cu=None, actual_usd=None, note="uncertain_post_dispatch_held")
            raise
        except Exception:
            budget.settle(res, actual_cu=None, actual_usd=None, note="post_dispatch_error_held")
            raise

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        budget.settle(res, actual_cu=resp.actual_cu, actual_usd=resp.actual_usd)
        resp.latency_ms = elapsed_ms
        return resp


class LocalDeterministicSolverAdapter(ModelAdapter):
    """Zero-cost local deterministic solver for structured math, OLS, and composition tasks."""

    def __init__(self, adapter_id: str = "local-deterministic-v1") -> None:
        self._caps = AdapterCapabilities(
            adapter_id=adapter_id,
            provider="local-deterministic",
            tier="tool",
            cost_cu_per_call=0.5,
            cost_usd_per_call=0.0,
            is_local=True,
            max_context_tokens=32768,
        )

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._caps

    def is_available(self) -> bool:
        return True

    def _invoke(self, task: dict[str, Any], *, max_tokens: int = 4096) -> AdapterResponse:
        kind = task.get("kind", "")
        spec = task.get("spec", {})

        if kind == "ols_regression":
            xs = [float(v) for v in spec["x"]]
            ys = [float(v) for v in spec["y"]]
            mx, my = statistics.fmean(xs), statistics.fmean(ys)
            sxx = sum((x - mx) ** 2 for x in xs)
            sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
            slope = sxy / sxx
            intercept = my - slope * mx
            ss_tot = sum((y - my) ** 2 for y in ys)
            ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
            r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 1.0
            out = {"slope": round(slope, 8), "intercept": round(intercept, 8), "r2": round(r2, 8)}
        elif kind == "linear_2x2":
            a1, b1, c1 = float(spec["a1"]), float(spec["b1"]), float(spec["c1"])
            a2, b2, c2 = float(spec["a2"]), float(spec["b2"]), float(spec["c2"])
            det = a1 * b2 - a2 * b1
            if abs(det) < 1e-12:
                raise AdapterError("singular_2x2_system")
            x = (c1 * b2 - c2 * b1) / det
            y = (a1 * c2 - a2 * c1) / det
            out = {"solution": {"x": round(x, 8), "y": round(y, 8)}}
        elif kind == "composition":
            upstream = spec.get("upstream_values", {})
            expr = spec["composition_expr"]
            val = safe_eval_math(expr, upstream)
            out = {
                "inherited_artifact_ids": list(spec.get("required_upstream_ids", [])),
                "composite_value": round(val, 8),
            }
        elif kind == "constraints":
            target_sum = float(spec.get("target_sum", 100.0))
            ratio = float(spec.get("ratio", 0.5))
            a = target_sum * ratio
            b = target_sum - a
            out = {"values": {"a": round(a, 8), "b": round(b, 8)}}
        else:
            out = {"status": "unsupported_by_deterministic_tool", "kind": kind}

        return AdapterResponse(
            adapter_id=self._caps.adapter_id,
            output=out,
            actual_cu=self._caps.cost_cu_per_call,
            actual_usd=0.0,
            latency_ms=0.0,
            raw_text=json.dumps(out),
        )


class OllamaAdapter(ModelAdapter):
    """Adapter for locally hosted open-weight models via Ollama HTTP API (loopback default)."""

    def __init__(
        self,
        model_name: str = "qwen2.5:7b",
        *,
        base_url: str = "http://127.0.0.1:11434",
        tier: str = "small-local",
        cost_cu_per_call: float = 2.0,
        timeout_s: float = 30.0,
    ) -> None:
        self.model_name = model_name
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        local_flag = is_loopback_url(self.base_url)
        self._caps = AdapterCapabilities(
            adapter_id=f"ollama:{model_name}",
            provider="ollama",
            tier=tier,
            cost_cu_per_call=cost_cu_per_call,
            cost_usd_per_call=0.0,
            is_local=local_flag,
        )

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._caps

    def is_available(self) -> bool:
        try:
            req = urllib.request.Request(f"{self.base_url}/api/tags", method="GET")
            with _open_http(req, timeout=1.5) as resp:
                return resp.status == 200
        except Exception:
            return False

    def _invoke(self, task: dict[str, Any], *, max_tokens: int = 4096) -> AdapterResponse:
        prompt = task.get("prompt") or json.dumps(task)
        payload = json.dumps({
            "model": self.model_name,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {"num_predict": int(max_tokens)},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with _open_http(req, timeout=self.timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderUnavailable(f"Ollama unreachable: {exc}") from exc

        text = body.get("response", "{}")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = {"text": text}
        return AdapterResponse(
            adapter_id=self._caps.adapter_id,
            output=parsed if isinstance(parsed, dict) else {"value": parsed},
            actual_cu=self._caps.cost_cu_per_call,
            actual_usd=0.0,
            latency_ms=0.0,
            raw_text=text,
        )


class OpenAICompatibleAdapter(ModelAdapter):
    """Adapter for local llama.cpp/vLLM servers OR explicitly opted-in nonlocal APIs.

    Non-loopback URLs are ALWAYS treated as `is_local=False` regardless of caller
    flags, and blocked by `BudgetGovernor` before any network probe unless
    `allow_nonlocal_dispatch=True`.
    """

    def __init__(
        self,
        model_name: str,
        *,
        base_url: str = "http://127.0.0.1:8080/v1",
        api_key: str | None = None,
        is_local: bool = True,
        tier: str = "medium-local",
        cost_cu_per_call: float = 5.0,
        cost_usd_per_call: float = 0.0,
        timeout_s: float = 30.0,
    ) -> None:
        self.model_name = model_name
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = timeout_s
        # Enforce loopback truth: a remote URL can never claim is_local=True
        effective_local = bool(is_local) and is_loopback_url(self.base_url)
        self._caps = AdapterCapabilities(
            adapter_id=f"openai-compat:{model_name}",
            provider="openai-compatible",
            tier=tier,
            cost_cu_per_call=cost_cu_per_call,
            cost_usd_per_call=0.0 if effective_local else float(cost_usd_per_call),
            is_local=effective_local,
        )

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._caps

    def is_available(self) -> bool:
        if not self._caps.is_local and not self.api_key:
            return False
        try:
            headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
            req = urllib.request.Request(f"{self.base_url}/models", headers=headers, method="GET")
            with _open_http(req, timeout=1.5) as resp:
                return resp.status == 200
        except Exception:
            return False

    def _invoke(self, task: dict[str, Any], *, max_tokens: int = 4096) -> AdapterResponse:
        prompt = task.get("prompt") or json.dumps(task)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = json.dumps({
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
            "max_tokens": int(max_tokens),
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=payload,
            headers=headers,
            method="POST",
        )
        try:
            with _open_http(req, timeout=self.timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderUnavailable(f"OpenAI-compatible endpoint unreachable: {exc}") from exc

        text = body["choices"][0]["message"]["content"]
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = {"text": text}

        # Conservative usage handling: if provider omits `usage`, hold worst-case (None)
        usage = body.get("usage")
        if isinstance(usage, dict) and "total_tokens" in usage:
            actual_cu: float | None = self._caps.cost_cu_per_call
            actual_usd: float | None = self._caps.cost_usd_per_call
        else:
            actual_cu = None
            actual_usd = None

        return AdapterResponse(
            adapter_id=self._caps.adapter_id,
            output=parsed if isinstance(parsed, dict) else {"value": parsed},
            actual_cu=actual_cu,
            actual_usd=actual_usd,
            latency_ms=0.0,
            raw_text=text,
            metadata={"usage_reported": isinstance(usage, dict)},
        )


class CalibratedModelAdapter(ModelAdapter):
    """Synthetic calibrated model-tier simulator for offline unit tests and synthetic benchmarks.

    NOT a real LLM and NOT a measurement of real frontier-model performance.
    """

    def __init__(
        self,
        adapter_id: str,
        *,
        tier: str,
        cost_cu_per_call: float,
        cost_usd_per_call: float = 0.0,
        is_local: bool = True,
        family_accuracy: dict[str, float] | None = None,
        seed: int = 42,
        online: bool = True,
    ) -> None:
        self._caps = AdapterCapabilities(
            adapter_id=adapter_id,
            provider="calibrated-sim",
            tier=tier,
            cost_cu_per_call=cost_cu_per_call,
            cost_usd_per_call=cost_usd_per_call,
            is_local=is_local,
        )
        self.family_accuracy = family_accuracy or {
            "quantitative_verification": 0.65,
            "iterative_premise_revision": 0.60,
            "modular_synthesis": 0.65,
            "open_ended_ambiguous": 0.45,
        }
        self._seed = seed
        self._online = online
        self._call_index = 0
        self._det = LocalDeterministicSolverAdapter()

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._caps

    def set_online(self, online: bool) -> None:
        self._online = online

    def is_available(self) -> bool:
        return self._online

    def _invoke(self, task: dict[str, Any], *, max_tokens: int = 4096) -> AdapterResponse:
        if not self._online:
            raise ProviderUnavailable(f"{self._caps.adapter_id} is offline")
        self._call_index += 1
        family = task.get("family", "quantitative_verification")
        task_id = str(task.get("task_id", self._call_index))
        attempt = int(task.get("attempt", 1))
        rng = random.Random(f"{self._seed}:{self._caps.adapter_id}:{task_id}:{attempt}")

        p_acc = self.family_accuracy.get(family, 0.5)
        if attempt > 1 and task.get("verifier_feedback") and family != "open_ended_ambiguous":
            p_acc = min(0.98, p_acc + 0.25 * (attempt - 1))

        succeed = rng.random() < p_acc
        kind = task.get("kind", "")

        if family == "open_ended_ambiguous":
            base_quality = p_acc
            noise = rng.uniform(-0.04, 0.04)
            quality = max(0.0, min(1.0, base_quality + noise))
            out = {
                "synthesis": f"Synthetic calibrated output by {self._caps.adapter_id} for {task_id}",
                "rubric_score": round(quality, 4),
                "calibrated_tier": self._caps.tier,
            }
        elif succeed:
            out = self._det._invoke(task).output
        else:
            truth = self._det._invoke(task).output
            out = self._corrupt_output(kind, truth, rng)

        return AdapterResponse(
            adapter_id=self._caps.adapter_id,
            output=out,
            actual_cu=self._caps.cost_cu_per_call,
            actual_usd=self._caps.cost_usd_per_call,
            latency_ms=0.0,
            raw_text=json.dumps(out),
            metadata={"calibrated_sim": True, "attempt": attempt},
        )

    @staticmethod
    def _corrupt_output(kind: str, truth: dict[str, Any], rng: random.Random) -> dict[str, Any]:
        delta = rng.choice([-1.0, 1.0]) * rng.uniform(0.15, 1.25)
        if kind == "linear_2x2" and "solution" in truth:
            sol = dict(truth["solution"])
            sol["x"] = round(float(sol["x"]) + delta, 6)
            return {"solution": sol}
        if kind == "ols_regression" and "slope" in truth:
            return {
                "slope": round(float(truth["slope"]) + delta, 6),
                "intercept": truth["intercept"],
                "r2": max(0.0, min(1.0, round(float(truth["r2"]) - abs(delta) * 0.2, 6))),
            }
        if kind == "composition" and "composite_value" in truth:
            return {
                "inherited_artifact_ids": truth.get("inherited_artifact_ids", []),
                "composite_value": round(float(truth["composite_value"]) + delta, 6),
            }
        if kind == "constraints" and "values" in truth:
            vals = dict(truth["values"])
            vals["a"] = round(float(vals["a"]) + delta * 10.0, 6)
            return {"values": vals}
        return {"error": "corrupted_output"}


class FailoverAdapterChain:
    """Continues executing when any individual AI provider becomes unavailable."""

    def __init__(self, adapters: list[ModelAdapter]) -> None:
        if not adapters:
            raise ValueError("FailoverAdapterChain requires at least one adapter")
        self.adapters = list(adapters)

    def execute(self, task: dict[str, Any], budget: BudgetGovernor) -> tuple[AdapterResponse, list[str]]:
        errors: list[str] = []
        for adapter in self.adapters:
            try:
                resp = adapter.execute(task, budget)
                return resp, errors
            except ProviderUnavailable as exc:
                errors.append(f"{adapter.capabilities.adapter_id}: {exc}")
                continue
        raise ProviderUnavailable(f"All adapters unavailable: {'; '.join(errors)}")
