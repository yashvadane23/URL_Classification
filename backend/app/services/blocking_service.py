from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.models.blocking import AllowlistEntry, BlockingAuditLog, BlockingRule, BlocklistEntry


def _pattern_matches(pattern: str, url: str, domain: str, resolved_ip: Optional[str]) -> bool:
    p = pattern.strip().lower()
    if not p or p == "*":
        return True
    u = url.lower()
    d = domain.lower()
    if p == d or d.endswith("." + p):
        return True
    if p in u:
        return True
    if resolved_ip and p == resolved_ip.lower():
        return True
    return False


def evaluate_blocking_policy(
    db: Session,
    *,
    url: str,
    domain: str,
    resolved_ip: Optional[str],
    verdict_status: str,
    primary_category_id: Optional[int],
    primary_group_code: Optional[str],
    is_restricted_category: bool,
    actor_user_id: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Evaluates Allowlist -> Explicit Blocklist -> Priority Blocking Rules.
    Honestly tracks enforcement target and confirmation status.
    """
    now = datetime.now(timezone.utc)

    # 1. Allowlist & Authorized Overrides take precedence
    allow_entries = db.query(AllowlistEntry).all()
    for entry in allow_entries:
        if entry.expires_at and entry.expires_at.replace(tzinfo=timezone.utc) < now:
            continue
        if _pattern_matches(entry.pattern, url, domain, resolved_ip):
            return {
                "is_blocked": False,
                "action": "allow",
                "reason": f"Matched allowlist/override ({entry.pattern}): {entry.reason or 'Authorized allow'}",
                "rule_id": None,
                "enforcement_target": "local_policy_engine",
                "enforcement_confirmed": True,
            }

    # 2. Explicit Blocklist entries
    block_entries = db.query(BlocklistEntry).filter(BlocklistEntry.is_active.is_(True)).all()
    for entry in block_entries:
        if _pattern_matches(entry.pattern, url, domain, resolved_ip):
            return {
                "is_blocked": True,
                "action": "block",
                "reason": f"Matched blocklist ({entry.pattern}): {entry.reason or entry.category_tag}",
                "rule_id": None,
                "enforcement_target": "local_policy_engine",
                "enforcement_confirmed": True,
            }

    # 3. Priority-ordered Blocking Rules
    # Explicit 'block' or 'allow' rules short-circuit immediately; 'warn' records a fallback warning
    # so a lower-priority 'block' rule (e.g., 18+ filter) is never shadowed by a generic warn rule.
    rules = (
        db.query(BlockingRule)
        .filter(BlockingRule.is_enabled.is_(True))
        .order_by(BlockingRule.priority.asc(), BlockingRule.id.asc())
        .all()
    )
    warn_fallback: Optional[Dict[str, Any]] = None
    for rule in rules:
        matched = False
        rt = rule.rule_type
        if rt == "malicious" and verdict_status == "malicious":
            matched = True
        elif rt == "phishing" and (primary_category_id in (1, 2, 3, 39) or verdict_status == "malicious" and primary_group_code == "A"):
            matched = True
        elif rt == "suspicious_domain" and verdict_status == "suspicious":
            matched = True
        elif rt == "adult_18_plus" and (is_restricted_category or primary_group_code == "C"):
            matched = True
        elif rt == "category" and rule.match_pattern and str(primary_category_id) == rule.match_pattern.strip():
            matched = True
        elif rt == "custom_pattern" and _pattern_matches(rule.match_pattern, url, domain, resolved_ip):
            matched = True

        if matched:
            decision = {
                "is_blocked": rule.action == "block",
                "action": rule.action,
                "reason": f"Rule '{rule.name}' ({rule.rule_type}) applied action '{rule.action}'",
                "rule_id": rule.id,
                "enforcement_target": rule.enforcement_target,
                "enforcement_confirmed": rule.enforcement_confirmed,
            }
            if rule.action in ("block", "allow"):
                return decision
            if warn_fallback is None:
                warn_fallback = decision

    if warn_fallback is not None:
        return warn_fallback

    return {
        "is_blocked": False,
        "action": "allow",
        "reason": "No blocking rule triggered",
        "rule_id": None,
        "enforcement_target": "local_policy_engine",
        "enforcement_confirmed": True,
    }


def log_blocking_event(
    db: Session,
    *,
    action: str,
    target: str,
    decision: str,
    enforcement_confirmed: bool,
    actor_user_id: Optional[int],
    details: Optional[Dict[str, Any]] = None,
) -> None:
    db.add(
        BlockingAuditLog(
            action=action,
            target=target[:500],
            decision=decision,
            enforcement_confirmed=enforcement_confirmed,
            actor_user_id=actor_user_id,
            details=details or {},
        )
    )
