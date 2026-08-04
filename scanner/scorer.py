"""Scoring engine — aggregates component results into a 0-100 risk score.

Default weights:
    heuristics  : 35%
    network     : 30%
    apis        : 35% (redistributed evenly if both API keys are missing)

Risk levels:
    Low    : 0  – 30
    Medium : 31 – 69
    High   : 70 – 100
"""

from __future__ import annotations

from typing import Optional

from scanner.schemas import ScanResult, ComponentResult


class Scorer:
    """Computes a final weighted risk score from individual component results."""

    BASE_WEIGHTS: dict[str, float] = {
        "heuristics": 0.35,
        "network": 0.30,
        "apis": 0.35,
    }

    def compute(
        self,
        *,
        url: str,
        normalized_url: str,
        heuristic_score: float,
        heuristic_details: list[str],
        network_score: float,
        network_details: list[str],
        vt_score: Optional[float],
        vt_details: Optional[list[str]],
        us_score: Optional[float],
        us_details: Optional[list[str]],
        scan_duration_ms: float,
    ) -> ScanResult:
        """Aggregate component scores and return a structured ScanResult."""
        components: list[ComponentResult] = []

        # --- Heuristics (always available) ---
        components.append(
            ComponentResult(
                name="Heuristics",
                score=heuristic_score,
                risk_level=self._risk_label(heuristic_score),
                details=heuristic_details,
                status="completed",
            )
        )

        # --- Network (always available) ---
        components.append(
            ComponentResult(
                name="Network",
                score=network_score,
                risk_level=self._risk_label(network_score),
                details=network_details,
                status="completed",
            )
        )

        # --- APIs (optional — one or both may be skipped) ---
        api_scores: list[float] = []
        api_available_count = 0

        if vt_score is not None:
            components.append(
                ComponentResult(
                    name="VirusTotal",
                    score=vt_score,
                    risk_level=self._risk_label(vt_score),
                    details=vt_details or [],
                    status="completed",
                )
            )
            api_scores.append(vt_score)
            api_available_count += 1
        else:
            components.append(
                ComponentResult(
                    name="VirusTotal",
                    score=0.0,
                    risk_level="none",
                    details=["Skipped — VT_API_KEY not set in environment"],
                    status="skipped",
                )
            )

        if us_score is not None:
            components.append(
                ComponentResult(
                    name="URLScan.io",
                    score=us_score,
                    risk_level=self._risk_label(us_score),
                    details=us_details or [],
                    status="completed",
                )
            )
            api_scores.append(us_score)
            api_available_count += 1
        else:
            components.append(
                ComponentResult(
                    name="URLScan.io",
                    score=0.0,
                    risk_level="none",
                    details=["Skipped — URLSCAN_API_KEY not set in environment"],
                    status="skipped",
                )
            )

        # --- Determine effective weights ---
        weights = dict(self.BASE_WEIGHTS)

        api_weight_available = self.BASE_WEIGHTS["apis"] * (
            api_available_count / 2.0
        )
        weights["apis"] = api_weight_available

        if api_available_count == 0:
            # Redistribute API weight — heuristics get more (60/40 split)
            redistributed = self.BASE_WEIGHTS["apis"]
            weights["heuristics"] += redistributed * 0.71
            weights["network"] += redistributed * 0.29
            del weights["apis"]

        # Normalize so enabled weights sum to 1.0
        total_weight = sum(weights.values())
        for key in weights:
            weights[key] /= total_weight

        # --- Apply combo multiplier for high-confidence multi-flag URLs ---
        # If heuristics triggered 3+ distinct flags, amplify the heuristic score
        combo_multiplier = 1.0
        if len(heuristic_details) >= 4:
            combo_multiplier = 1.35
        elif len(heuristic_details) >= 3:
            combo_multiplier = 1.2

        adjusted_heuristic = min(heuristic_score * combo_multiplier, 100.0)

        # --- Compute final score ---
        final_score = (
            adjusted_heuristic * weights["heuristics"]
            + network_score * weights["network"]
        )

        if api_scores:
            api_avg = sum(api_scores) / len(api_scores)
            final_score += api_avg * weights.get("apis", 0.0)

        final_score = round(min(final_score, 100.0), 1)
        risk_level = self._risk_label(final_score)
        summary = self._generate_summary(final_score, risk_level)

        return ScanResult(
            url=url,
            normalized_url=normalized_url,
            final_score=final_score,
            risk_level=risk_level,
            summary=summary,
            components=components,
            scan_duration_ms=round(scan_duration_ms, 1),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _risk_label(score: float) -> str:
        """Map a numeric score to a human-readable risk level."""
        if score <= 30.0:
            return "Low"
        if score <= 60.0:
            return "Medium"
        return "High"

    @staticmethod
    def _generate_summary(score: float, level: str) -> str:
        """Produce a concise human-readable summary for the scan result."""
        if level == "Low":
            return (
                f"This URL appears safe (score: {score}/100). "
                "No major risk indicators were found."
            )
        if level == "Medium":
            return (
                f"This URL shows moderate risk (score: {score}/100). "
                "Exercise caution before visiting."
            )
        return (
            f"This URL is HIGH risk (score: {score}/100). "
            "Strongly recommend avoiding it."
        )
