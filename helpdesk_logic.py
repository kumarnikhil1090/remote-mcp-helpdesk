"""Generic rule-based IT help desk triage logic.

Replace or extend these placeholder functions with real ticketing, ML, or
knowledge-base integrations when ready for deployment.
"""

from __future__ import annotations

import re
from typing import Any

CATEGORY_RULES: list[dict[str, Any]] = [
    {
        "category": "Security",
        "routing_queue": "SecOps",
        "keywords": (
            "phishing",
            "malware",
            "ransomware",
            "breach",
            "virus",
            "suspicious",
            "unauthorized",
            "compromised",
            "hack",
            "data leak",
            "ddos",
            "trojan",
        ),
    },
    {
        "category": "Cloud & Infrastructure",
        "routing_queue": "Cloud & Infra",
        "keywords": (
            "outage",
            "production",
            "prod",
            "server",
            "database",
            "aws",
            "azure",
            "gcp",
            "kubernetes",
            "docker",
            "deployment",
            "api",
            "500",
            "502",
            "503",
            "cluster",
        ),
    },
    {
        "category": "Network & Connectivity",
        "routing_queue": "NetOps",
        "keywords": (
            "vpn",
            "wifi",
            "wi-fi",
            "network",
            "internet",
            "dns",
            "firewall",
            "ethernet",
            "proxy",
            "latency",
            "packet loss",
            "disconnect",
            "connection",
        ),
    },
    {
        "category": "Access & Identity",
        "routing_queue": "IAM Team",
        "keywords": (
            "password",
            "login",
            "log in",
            "sso",
            "mfa",
            "2fa",
            "locked out",
            "unlock",
            "permission",
            "access",
            "account",
            "okta",
            "active directory",
            "reset",
        ),
    },
    {
        "category": "Hardware",
        "routing_queue": "Workplace Hardware",
        "keywords": (
            "laptop",
            "monitor",
            "keyboard",
            "mouse",
            "printer",
            "dock",
            "battery",
            "screen",
            "charger",
            "desktop",
            "headset",
            "usb",
            "webcam",
        ),
    },
    {
        "category": "Software & Applications",
        "routing_queue": "App Support",
        "keywords": (
            "install",
            "license",
            "crash",
            "update",
            "outlook",
            "teams",
            "slack",
            "office",
            "excel",
            "word",
            "browser",
            "chrome",
            "software",
            "app",
            "application",
            "bug",
        ),
    },
]

PRIORITY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "P1": (
        "outage",
        "production down",
        "prod down",
        "system down",
        "ransomware",
        "data breach",
        "security breach",
        "all users",
        "company-wide",
        "company wide",
        "critical",
        "emergency",
        "p1",
        "sev1",
        "sev 1",
    ),
    "P2": (
        "urgent",
        "cannot work",
        "can't work",
        "blocked",
        "vpn down",
        "email down",
        "server error",
        "crash",
        "crashing",
        "locked out",
        "unable to login",
        "unable to log in",
        "500",
        "503",
        "high priority",
        "p2",
        "sev2",
    ),
    "P3": (
        "slow",
        "intermittent",
        "error",
        "issue",
        "broken",
        "failed",
        "failing",
        "printer",
        "access",
        "password",
        "not working",
        "unable to",
        "p3",
    ),
    "P4": (
        "question",
        "how to",
        "inquiry",
        "enhancement",
        "feature request",
        "new software",
        "minor",
        "cosmetic",
        "when convenient",
        "p4",
    ),
}

PRIORITY_LABELS: dict[str, str] = {
    "P1": "Critical",
    "P2": "High",
    "P3": "Medium",
    "P4": "Low",
}

PRIORITY_ALIASES: dict[str, str] = {
    "p1": "P1",
    "critical": "P1",
    "sev1": "P1",
    "p2": "P2",
    "high": "P2",
    "sev2": "P2",
    "p3": "P3",
    "medium": "P3",
    "normal": "P3",
    "sev3": "P3",
    "p4": "P4",
    "low": "P4",
    "sev4": "P4",
}

SLA_MATRIX: dict[str, dict[str, Any]] = {
    "P1": {"first_response_minutes": 15, "sla_target_hours": 4.0},
    "P2": {"first_response_minutes": 30, "sla_target_hours": 8.0},
    "P3": {"first_response_minutes": 120, "sla_target_hours": 24.0},
    "P4": {"first_response_minutes": 240, "sla_target_hours": 72.0},
}

CATEGORY_TIME_MULTIPLIERS: dict[str, float] = {
    "Access & Identity": 0.7,
    "Software & Applications": 0.9,
    "General IT Support": 1.0,
    "Network & Connectivity": 1.0,
    "Security": 1.1,
    "Cloud & Infrastructure": 1.2,
    "Hardware": 1.3,
}

COMPLEXITY_MULTIPLIERS: dict[str, float] = {
    "low": 0.75,
    "medium": 1.0,
    "high": 1.4,
}


def _match_keywords(text: str, keywords: tuple[str, ...]) -> list[str]:
    lowered = text.lower()
    matched: list[str] = []
    for kw in keywords:
        pattern = rf"(?<!\w){re.escape(kw.lower())}(?!\w)"
        if re.search(pattern, lowered):
            matched.append(kw)
    return matched


def classify_category(title: str, description: str = "") -> dict[str, Any]:
    """Classify an IT help desk ticket into a support category and routing queue."""
    combined = f"{title} {description}".strip()
    best_rule: dict[str, Any] | None = None
    best_matches: list[str] = []

    for rule in CATEGORY_RULES:
        matches = _match_keywords(combined, rule["keywords"])
        if len(matches) > len(best_matches):
            best_rule = rule
            best_matches = matches

    if best_rule is None:
        return {
            "category": "General IT Support",
            "routing_queue": "Tier 1 Service Desk",
            "confidence": "low",
            "matched_keywords": [],
        }

    confidence = "high" if len(best_matches) >= 2 else "medium"
    return {
        "category": best_rule["category"],
        "routing_queue": best_rule["routing_queue"],
        "confidence": confidence,
        "matched_keywords": best_matches,
    }


def determine_priority(
    title: str,
    description: str = "",
    affected_users: int = 1,
    is_vip: bool = False,
) -> dict[str, Any]:
    """Determine ticket priority (P1-P4) from text signals, blast radius, and VIP status."""
    users = max(1, affected_users)
    combined = f"{title} {description}".strip()

    p1_hits = _match_keywords(combined, PRIORITY_KEYWORDS["P1"])
    p2_hits = _match_keywords(combined, PRIORITY_KEYWORDS["P2"])
    p3_hits = _match_keywords(combined, PRIORITY_KEYWORDS["P3"])
    p4_hits = _match_keywords(combined, PRIORITY_KEYWORDS["P4"])

    reasons: list[str] = []
    matched_signals: list[str] = []

    if p1_hits or users >= 50:
        priority = "P1"
        if p1_hits:
            matched_signals.extend(p1_hits)
            reasons.append(f"critical signals detected ({', '.join(p1_hits)})")
        if users >= 50:
            reasons.append(f"widespread impact ({users} affected users)")
    elif p2_hits or users >= 10:
        priority = "P2"
        if p2_hits:
            matched_signals.extend(p2_hits)
            reasons.append(f"high-urgency signals detected ({', '.join(p2_hits)})")
        if users >= 10:
            reasons.append(f"team-wide impact ({users} affected users)")
    elif p3_hits or users >= 2:
        priority = "P3"
        if p3_hits:
            matched_signals.extend(p3_hits)
            reasons.append(f"standard issue signals detected ({', '.join(p3_hits)})")
        if users >= 2:
            reasons.append(f"multiple users affected ({users} affected users)")
    else:
        priority = "P4"
        if p4_hits:
            matched_signals.extend(p4_hits)
            reasons.append(f"low-urgency request signals detected ({', '.join(p4_hits)})")
        else:
            reasons.append("no urgent impact indicators found")

    if is_vip and priority in {"P3", "P4"}:
        escalated = "P2" if priority == "P3" else "P3"
        reasons.append(f"VIP escalation applied ({priority} -> {escalated})")
        priority = escalated

    return {
        "priority": priority,
        "label": PRIORITY_LABELS[priority],
        "reason": "; ".join(reasons),
        "affected_users": users,
        "is_vip": is_vip,
        "matched_signals": matched_signals,
    }


def determine_resolution_time(
    priority: str,
    category: str = "General IT Support",
    complexity: str = "medium",
) -> dict[str, Any]:
    """Estimate first-response SLA and resolution time in hours for a ticket."""
    normalized_priority = PRIORITY_ALIASES.get(priority.strip().lower())
    if normalized_priority is None:
        raise ValueError(
            f"Unsupported priority '{priority}'. Expected one of: P1, P2, P3, P4 "
            "(or Critical, High, Medium, Low)."
        )

    normalized_complexity = complexity.strip().lower()
    if normalized_complexity not in COMPLEXITY_MULTIPLIERS:
        raise ValueError(
            f"Unsupported complexity '{complexity}'. Expected one of: low, medium, high."
        )

    sla = SLA_MATRIX[normalized_priority]
    category_multiplier = CATEGORY_TIME_MULTIPLIERS.get(category, 1.0)
    complexity_multiplier = COMPLEXITY_MULTIPLIERS[normalized_complexity]

    estimated_hours = round(
        max(0.5, sla["sla_target_hours"] * category_multiplier * complexity_multiplier),
        1,
    )
    within_sla = estimated_hours <= sla["sla_target_hours"]
    escalation_required = (
        normalized_priority == "P1"
        or category == "Security"
        or not within_sla
    )

    return {
        "priority": normalized_priority,
        "priority_label": PRIORITY_LABELS[normalized_priority],
        "category": category,
        "complexity": normalized_complexity,
        "first_response_minutes": sla["first_response_minutes"],
        "sla_target_hours": sla["sla_target_hours"],
        "estimated_resolution_hours": estimated_hours,
        "within_sla": within_sla,
        "escalation_required": escalation_required,
    }


def triage_ticket(
    title: str,
    description: str = "",
    affected_users: int = 1,
    is_vip: bool = False,
    complexity: str = "medium",
) -> dict[str, Any]:
    """Run category classification, priority determination, and SLA estimation together."""
    category_result = classify_category(title=title, description=description)
    priority_result = determine_priority(
        title=title,
        description=description,
        affected_users=affected_users,
        is_vip=is_vip,
    )
    resolution_result = determine_resolution_time(
        priority=priority_result["priority"],
        category=category_result["category"],
        complexity=complexity,
    )
    return {
        "classification": category_result,
        "priority": priority_result,
        "resolution": resolution_result,
    }
