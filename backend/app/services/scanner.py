from datetime import datetime, timezone
from uuid import uuid4

from backend.app.services.model_runtime import predict_url
from backend.app.services.threat_intel import lookup_url
from backend.app.security.email_parser import parse_email
from ml.src.features import (
    extract_url_features,
    parse_http_url,
    redact_url,
    rule_evidence,
    url_hash,
)


def _risk_band(verdict: str, rule_points: int) -> str:
    if verdict == "likely_phishing" or rule_points >= 30:
        return "high"
    if verdict == "needs_review" or rule_points > 0:
        return "medium"
    return "low"


def evaluate_url(value: str) -> dict[str, object]:
    _, parsed, canonical_host = parse_http_url(value)
    features = extract_url_features(value)
    normalized_display = redact_url(value)
    model = predict_url(features)
    intelligence = lookup_url(value)
    rules = rule_evidence(features, value)
    rule_points = sum(int(item["points"]) for item in rules)

    if intelligence["matched"]:
        verdict = "likely_phishing"
        summary = "This exact URL appears in the local verified PhishTank feed."
    elif model["status"] == "available" and model["prediction"] == "phishing":
        verdict = "likely_phishing"
        summary = "The URL model estimates phishing risk above its validation-selected threshold."
    elif model["status"] == "available" and abs(
        float(model["score"]) - float(model["threshold"])
    ) <= 0.08:
        verdict = "needs_review"
        summary = "The model estimate is close to its decision threshold."
    elif rules or (
        model["status"] == "available" and model["prediction"] == "non_phishing"
    ):
        verdict = "needs_review" if rules else "no_known_threat"
        summary = (
            "One or more structural signals need human interpretation."
            if rules
            else "No known threat was detected; this is not a safety guarantee."
        )
    else:
        verdict = "no_known_threat"
        summary = "No known threat was detected; this is not a safety guarantee."

    evidence: list[dict[str, object]] = [dict(item) for item in rules]
    if model["status"] == "available":
        evidence.append(
            {
                "type": "model",
                "source": "model",
                "severity": "high" if model["prediction"] == "phishing" else "info",
                "points": 0,
                "title": "Supervised URL model",
                "matched": f"{float(model['score']):.1%} (threshold {float(model['threshold']):.2f})",
                "description": (
                    f"Model estimate: {float(model['score']):.1%}; "
                    f"validation threshold: {float(model['threshold']):.2f}."
                ),
            }
        )
    else:
        evidence.append(
            {
                "type": "model",
                "source": "model",
                "severity": "info",
                "points": 0,
                "title": "Supervised URL model unavailable",
                "description": "No trained artifact is installed; this verdict uses only rules and feed evidence.",
            }
        )
    if intelligence["matched"]:
        evidence.append(
            {
                "type": "threat_intel",
                "source": "threat_intel",
                "severity": "high",
                "points": 0,
                "title": "PhishTank exact URL match",
                "description": "The exact normalized URL matched the installed local verified feed.",
            }
        )

    return {
        "url_display": normalized_display,
        "url_hash": url_hash(value),
        "canonical_host": canonical_host,
        "query_redacted": bool(parsed.query),
        "verdict": verdict,
        "risk_band": _risk_band(verdict, rule_points),
        "summary": summary,
        "model": model,
        "threat_intel": intelligence,
        "evidence": evidence,
        "features": features,
        "rule_points": rule_points,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }


def evaluate_email(raw: bytes) -> dict[str, object]:
    parsed_email = parse_email(raw)
    message_rules: list[dict[str, object]] = [dict(item) for item in parsed_email["signals"]]
    findings: list[dict[str, object]] = [dict(item) for item in message_rules]
    url_findings: list[dict[str, object]] = []
    model_versions: set[str] = set()
    seen_hashes: set[str] = set()

    for candidate in parsed_email["urls"]:
        try:
            result = evaluate_url(str(candidate))
        except ValueError:
            findings.append(
                {
                    "type": "rule",
                    "source": "url",
                    "severity": "medium",
                    "points": 8,
                    "title": "Extracted URL could not be analyzed",
                    "matched": str(candidate)[:120],
                    "description": (
                        "A link extracted from the message was rejected by the strict HTTP/HTTPS URL parser."
                    ),
                }
            )
            continue

        digest = str(result["url_hash"])
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        url_findings.append(result)

        url_display = str(result["url_display"])
        for ev in result["evidence"]:
            ev_copy = dict(ev)
            ev_type = ev_copy.get("type")
            if ev_type == "model":
                model_obj = result["model"]
                ev_copy["source"] = "url"
                ev_copy["url"] = url_display
                if isinstance(model_obj, dict) and model_obj.get("status") == "available":
                    score = float(model_obj["score"])
                    threshold = float(model_obj["threshold"])
                    ev_copy["title"] = f"Supervised URL model estimate ({result['canonical_host']})"
                    ev_copy["matched"] = f"{score:.1%} (threshold {threshold:.2f})"
                    ev_copy["description"] = (
                        f"URL model estimate for {url_display}: {score:.1%} "
                        f"(validation threshold: {threshold:.2f}). Evaluates extracted URL structure only."
                    )
                else:
                    ev_copy["title"] = f"Supervised URL model unavailable ({result['canonical_host']})"
                    ev_copy["matched"] = "No trained artifact"
                    ev_copy["description"] = (
                        f"No trained URL model is loaded to score {url_display}; heuristic rules and feed lookups remain active."
                    )
            elif ev_type == "threat_intel":
                ev_copy["source"] = "threat_intel"
                ev_copy["url"] = url_display
                ev_copy["matched"] = url_display
            else:
                ev_copy["source"] = "url"
                ev_copy["url"] = url_display
                if ev_copy.get("title") == "Sensitive-action wording":
                    ev_copy["title"] = "Sensitive-action wording (URL)"
                ev_copy["description"] = f"For {url_display}: {ev_copy.get('description', '')}"
            findings.append(ev_copy)

        model = result["model"]
        if isinstance(model, dict) and model.get("model_version"):
            model_versions.add(str(model["model_version"]))

    phishing_link = any(
        result["verdict"] == "likely_phishing" for result in url_findings
    )
    uncertain_link = any(
        result["verdict"] == "needs_review" for result in url_findings
    )
    if phishing_link:
        verdict = "likely_phishing"
        summary = "At least one extracted URL triggered a phishing detection or threat-feed match; review all evidence."
    elif uncertain_link and message_rules:
        verdict = "needs_review"
        summary = "Both message-level indicators and extracted URL signals need human review."
    elif uncertain_link:
        verdict = "needs_review"
        summary = "One or more extracted URL signals need human review."
    elif message_rules:
        verdict = "needs_review"
        summary = "Message-level heuristic indicators need human review."
    else:
        verdict = "no_known_threat"
        summary = "No known threat was detected; this is not a safety guarantee."

    rule_points = sum(int(item["points"]) for item in findings)
    if not url_findings:
        model_status = "not_evaluated"
    elif any(
        isinstance(result["model"], dict)
        and result["model"].get("status") == "available"
        for result in url_findings
    ):
        model_status = "available"
    else:
        model_status = "not_trained"

    return {
        "verdict": verdict,
        "risk_band": _risk_band(verdict, rule_points),
        "rule_points": rule_points,
        "summary": summary,
        "email": {
            "from": parsed_email["from"],
            "sender_name": parsed_email["sender_name"],
            "sender_address": parsed_email["sender_address"],
            "sender_domain": parsed_email["sender_domain"],
            "to": parsed_email["to"],
            "recipient_addresses": parsed_email["recipient_addresses"],
            "reply_to": parsed_email["reply_to"],
            "reply_to_address": parsed_email["reply_to_address"],
            "reply_to_domain": parsed_email["reply_to_domain"],
            "reply_to_mismatch": parsed_email["reply_to_mismatch"],
            "domain_comparison": parsed_email["domain_comparison"],
            "subject": parsed_email["subject"],
            "has_subject": bool(parsed_email["subject"]),
            "date": parsed_email["date"],
            "date_iso": parsed_email["date_iso"],
            "message_id": parsed_email["message_id"],
            "extracted_url_count": len(url_findings),
            "message_evidence": message_rules,
        },
        "urls": url_findings,
        "evidence": findings,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "model_versions": sorted(model_versions),
        "model_status": model_status,
    }


def build_case(
    input_type: str, result: dict[str, object], model_version: str | None = None
) -> dict[str, object]:
    verdict = str(result["verdict"])
    return {
        "id": str(uuid4()),
        "input_type": input_type,
        "submitted_at": result["analyzed_at"],
        "verdict": verdict,
        "risk_band": result["risk_band"],
        "review_status": "pending" if verdict != "no_known_threat" else "not_required",
        "model_version": model_version,
        "summary": result["summary"],
        "details": result,
    }


def model_version_from(result: dict[str, object]) -> str | None:
    model = result.get("model")
    if isinstance(model, dict):
        version = model.get("model_version")
        return str(version) if version else None
    return None
