import re
from email import policy
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ml.src.features import parse_http_url

URL_PATTERN = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
WRAPPED_ANGLE_URL_PATTERN = re.compile(
    r"<\s*(https?://[^<>\s]+(?:\r?\n[ \t]*[^<>\s]+)+)\s*>",
    re.IGNORECASE,
)
TRAILING_URL_PUNCTUATION = ".,;:!?"
CLOSING_PAIRS = {")": "(", "]": "[", "}": "{"}

KNOWN_HEADER_NAMES = {
    "authentication-results",
    "bcc",
    "cc",
    "content-description",
    "content-disposition",
    "content-id",
    "content-language",
    "content-transfer-encoding",
    "content-type",
    "date",
    "delivered-to",
    "dkim-signature",
    "from",
    "in-reply-to",
    "list-unsubscribe",
    "message-id",
    "mime-version",
    "received",
    "received-spf",
    "references",
    "reply-to",
    "return-path",
    "sender",
    "subject",
    "to",
    "user-agent",
}

URGENT_TERMS = (
    "urgent verification",
    "immediate action",
    "action required",
    "within 24 hours",
    "within 48 hours",
    "account suspension",
    "account suspended",
    "has been suspended",
    "final notice",
    "immediately",
    "suspended",
    "urgent",
    "act now",
)

CREDENTIAL_PAYMENT_TERMS = (
    "credit card",
    "debit card",
    "bank account",
    "wire transfer",
    "routing number",
    "card number",
    "pin code",
    "credentials",
    "password",
    "passcode",
    "payment",
    "billing",
    "invoice",
    "cvv",
)

SENSITIVE_ACTION_TERMS = (
    "verify your account",
    "verify your identity",
    "confirm your account",
    "confirm your identity",
    "update your account",
    "unlock your account",
    "reactivate your account",
    "account verification",
    "account recovery",
    "verify account",
    "re-verify",
    "sign in",
    "sign-in",
    "log in",
)

BLOCK_TAGS = {
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "div",
    "dl",
    "dt",
    "dd",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "td",
    "th",
    "tr",
    "ul",
}
SKIP_CONTENT_TAGS = {"script", "style", "noscript", "head"}
LINK_ANCHOR_TAGS = {"a", "area"}


def _compile_term_patterns(terms: tuple[str, ...]) -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for term in terms:
        pattern = re.compile(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", re.IGNORECASE)
        patterns.append((term, pattern))
    return patterns


_URGENT_PATTERNS = _compile_term_patterns(URGENT_TERMS)
_CREDENTIAL_PATTERNS = _compile_term_patterns(CREDENTIAL_PAYMENT_TERMS)
_SENSITIVE_ACTION_PATTERNS = _compile_term_patterns(SENSITIVE_ACTION_TERMS)


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.text_chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in SKIP_CONTENT_TAGS:
            self._skip_depth += 1
            return
        if tag_lower in BLOCK_TAGS and self._skip_depth == 0:
            self.text_chunks.append(" ")
        if tag_lower in LINK_ANCHOR_TAGS:
            for name, value in attrs:
                if name and name.lower() == "href" and value:
                    candidate = value.strip()
                    if candidate.lower().startswith(("http://", "https://")):
                        self.hrefs.append(candidate)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in SKIP_CONTENT_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_lower in BLOCK_TAGS and self._skip_depth == 0:
            self.text_chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self.text_chunks.append(data)


def _preprocess_raw_bytes(raw: bytes) -> bytes:
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    # Strip accidental leading blank lines before pasted RFC 822 headers.
    stripped = raw.lstrip(b"\r\n")
    if not stripped:
        return raw

    # Peek at the first header block to avoid mistaking plain body text
    # containing a colon (e.g. "Urgent: please verify..." or "https://...")
    # for RFC 822 message headers when no recognized header is present.
    header_block = re.split(rb"\r?\n\r?\n", stripped, maxsplit=1)[0]
    first_lines = header_block.splitlines()
    has_recognized_header = False
    for line in first_lines:
        if line.startswith((b" ", b"\t")):
            continue
        if b":" not in line:
            break
        name = line.split(b":", 1)[0].strip().decode("ascii", errors="ignore").lower()
        if name in KNOWN_HEADER_NAMES or name.startswith("x-"):
            has_recognized_header = True
            break

    if not has_recognized_header and first_lines:
        first_line = first_lines[0]
        if b":" in first_line and not first_line.lstrip().startswith((b"http:", b"https:")):
            # Might be prose starting with "Urgent: ..." or "Note: ..."; treat entire text as body.
            return b"\n" + stripped
        if first_line.lstrip().startswith((b"http:", b"https:")):
            return b"\n" + stripped
    return stripped


def _safe_header_text(message: object, header_name: str) -> str | None:
    try:
        values = message.get_all(header_name)
    except Exception:
        return None
    if not values:
        return None
    cleaned_parts: list[str] = []
    for raw_val in values:
        try:
            text = str(raw_val).strip()
        except Exception:
            try:
                text = str(make_header(decode_header(repr(raw_val)))).strip()
            except Exception:
                continue
        if "=?" in text:
            try:
                text = str(make_header(decode_header(text))).strip()
            except Exception:
                pass
        if text:
            cleaned_parts.append(text)
    if not cleaned_parts:
        return None
    return ", ".join(cleaned_parts)


def _extract_addresses(header_value: str | None) -> list[dict[str, str | None]]:
    if not header_value:
        return []
    parsed_items: list[dict[str, str | None]] = []
    seen_addresses: set[str] = set()
    for display_name, address in getaddresses([header_value]):
        clean_name = display_name.strip() or None
        if clean_name and "=?" in clean_name:
            try:
                clean_name = str(make_header(decode_header(clean_name))).strip() or None
            except Exception:
                pass
        clean_addr = address.strip().rstrip(".")
        if "@" not in clean_addr:
            continue
        local_part, domain_part = clean_addr.rsplit("@", 1)
        local_part = local_part.strip()
        domain_part = domain_part.strip().rstrip(".").lower()
        domain_labels = domain_part.split(".")
        if not local_part or len(domain_labels) < 2 or any(not label for label in domain_labels):
            continue
        try:
            ascii_domain = domain_part.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        normalized_addr = f"{local_part.lower()}@{ascii_domain}"
        if normalized_addr in seen_addresses:
            continue
        seen_addresses.add(normalized_addr)
        formatted = f"{clean_name} <{normalized_addr}>" if clean_name else normalized_addr
        parsed_items.append(
            {
                "name": clean_name,
                "address": normalized_addr,
                "domain": ascii_domain,
                "formatted": formatted,
            }
        )
    return parsed_items


def _parse_date_header(date_value: str | None) -> tuple[str | None, str | None]:
    if not date_value:
        return None, None
    cleaned = date_value.strip()
    if not cleaned:
        return None, None
    try:
        dt = parsedate_to_datetime(cleaned)
        return cleaned, dt.isoformat()
    except (TypeError, ValueError, IndexError, OverflowError):
        return cleaned, None


def _clean_extracted_url(raw_url: str) -> str:
    candidate = raw_url.strip()
    while candidate:
        last_char = candidate[-1]
        if last_char in TRAILING_URL_PUNCTUATION:
            if last_char == "?" and "?" in candidate[:-1]:
                break
            candidate = candidate[:-1]
            continue
        if last_char in CLOSING_PAIRS:
            opener = CLOSING_PAIRS[last_char]
            if candidate.count(last_char) > candidate.count(opener):
                candidate = candidate[:-1]
                continue
        break
    return candidate


def _url_dedup_key(url: str) -> str:
    try:
        normalized, _, _ = parse_http_url(url)
        return normalized
    except ValueError:
        try:
            split = urlsplit(url.strip())
            return f"{split.scheme.lower()}://{split.netloc.lower()}{split.path or '/'}" + (
                f"?{split.query}" if split.query else ""
            )
        except ValueError:
            return url.strip()


def _extract_urls(plain_sources: list[str], href_sources: list[str], max_urls: int = 25) -> list[str]:
    urls: list[str] = []
    seen_keys: set[str] = set()

    def _add_candidate(raw_candidate: str) -> None:
        if len(urls) >= max_urls:
            return
        cleaned = _clean_extracted_url(raw_candidate)
        if not cleaned or not cleaned.lower().startswith(("http://", "https://")):
            return
        key = _url_dedup_key(cleaned)
        if key not in seen_keys:
            seen_keys.add(key)
            urls.append(cleaned)

    # First collect explicit anchor hrefs from HTML parts (preserving original href evidence)
    for href in href_sources:
        _add_candidate(href)
        if len(urls) >= max_urls:
            return urls

    # Collect URLs in visible text and plain-text parts (handling angle-wrapped multiline URLs first)
    for source in plain_sources:
        for wrapped_match in WRAPPED_ANGLE_URL_PATTERN.finditer(source):
            unwrapped = re.sub(r"\r?\n[ \t]*", "", wrapped_match.group(1))
            _add_candidate(unwrapped)
        for match in URL_PATTERN.finditer(source):
            _add_candidate(match.group(0))
            if len(urls) >= max_urls:
                return urls

    return urls


def _decode_message(raw: bytes) -> tuple[object, str, list[str], list[str]]:
    if not raw or not raw.strip():
        raise ValueError("No email content received.")
    prepared = _preprocess_raw_bytes(raw)
    try:
        message = BytesParser(policy=policy.default).parsebytes(prepared)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("The email could not be parsed. Check the message format.") from exc

    body_text_parts: list[str] = []
    plain_url_sources: list[str] = []
    href_sources: list[str] = []

    parts = message.walk() if message.is_multipart() else (message,)
    for part in parts:
        if part.get_content_maintype() == "multipart":
            continue
        content_type = (part.get_content_type() or "").lower()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, ValueError, KeyError):
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            try:
                content = payload.decode(charset, errors="replace")
            except LookupError:
                content = payload.decode("utf-8", errors="replace")
        if not isinstance(content, str):
            continue

        looks_like_html = content_type == "text/html" or bool(
            re.search(
                r"<\s*(?:!doctype\s+html|html\b|body\b|div\b|table\b|a\s+[^>]*href=)",
                content,
                re.IGNORECASE,
            )
        )
        if looks_like_html:
            extractor = _HTMLTextExtractor()
            extractor.feed(content)
            extractor.close()
            visible_text = " ".join(extractor.text_chunks)
            visible_text = re.sub(r"[ \t]+\n", "\n", visible_text)
            visible_text = re.sub(r"\n{2,}", "\n", visible_text).strip()
            if visible_text:
                body_text_parts.append(visible_text)
                plain_url_sources.append(visible_text)
            href_sources.extend(extractor.hrefs)
        else:
            body_text_parts.append(content)
            plain_url_sources.append(content)

    # Fallback if malformed non-multipart body had no recognized text/* type
    if not body_text_parts and not href_sources and not message.is_multipart():
        raw_payload = message.get_payload(decode=True)
        if isinstance(raw_payload, bytes) and raw_payload:
            decoded_fallback = raw_payload.decode("utf-8", errors="replace")
            body_text_parts.append(decoded_fallback)
            plain_url_sources.append(decoded_fallback)

    body_text = "\n".join(body_text_parts).strip()
    return message, body_text, plain_url_sources, href_sources


def _find_matched_terms(
    patterns: list[tuple[str, re.Pattern[str]]],
    subject_text: str,
    body_text_no_urls: str,
) -> tuple[list[str], str | None]:
    matched_terms: list[str] = []
    in_subject = False
    in_body = False
    for label, pattern in patterns:
        sub_hit = bool(subject_text and pattern.search(subject_text))
        body_hit = bool(body_text_no_urls and pattern.search(body_text_no_urls))
        if sub_hit or body_hit:
            matched_terms.append(label)
            in_subject = in_subject or sub_hit
            in_body = in_body or body_hit
    if in_subject and in_body:
        source = "subject & body"
    elif in_subject:
        source = "subject"
    elif in_body:
        source = "body"
    else:
        source = None
    return matched_terms, source


def parse_email(raw: bytes) -> dict[str, object]:
    message, body_text, plain_url_sources, href_sources = _decode_message(raw)

    subject = _safe_header_text(message, "Subject")
    if subject:
        subject = subject[:500]
    from_header = _safe_header_text(message, "From")
    to_header = _safe_header_text(message, "To")
    reply_to_header = _safe_header_text(message, "Reply-To")
    date_raw = _safe_header_text(message, "Date")
    date_display, date_iso = _parse_date_header(date_raw)
    message_id = _safe_header_text(message, "Message-ID")

    from_addrs = _extract_addresses(from_header)
    to_addrs = _extract_addresses(to_header)
    reply_addrs = _extract_addresses(reply_to_header)

    primary_from = from_addrs[0] if from_addrs else None
    primary_reply = reply_addrs[0] if reply_addrs else None

    sender_name = primary_from["name"] if primary_from else None
    sender_address = primary_from["address"] if primary_from else None
    sender_domain = primary_from["domain"] if primary_from else None
    from_display = primary_from["formatted"] if primary_from else from_header

    reply_to_address = primary_reply["address"] if primary_reply else None
    reply_domain = primary_reply["domain"] if primary_reply else None
    reply_to_display = (
        ", ".join(item["formatted"] or "" for item in reply_addrs)
        if reply_addrs
        else reply_to_header
    )

    recipient_addresses = [item["address"] for item in to_addrs if item["address"]]
    to_display = (
        ", ".join(item["formatted"] or "" for item in to_addrs)
        if to_addrs
        else to_header
    )

    urls = _extract_urls(plain_url_sources, href_sources)

    # Remove literal URL strings from body text before message-prose keyword matching
    # so URL tokens like "/login" or "verify-" are attributed strictly to the URL, not prose.
    body_text_no_urls = URL_PATTERN.sub(" ", body_text)
    subject_text = subject or ""

    signals: list[dict[str, object]] = []

    # A. Sender and Reply-To mismatch (ONLY when BOTH valid addresses & domains exist and differ)
    reply_to_mismatch = False
    if sender_domain and reply_addrs:
        mismatched_reply_domains = [
            item["domain"]
            for item in reply_addrs
            if item["domain"] and item["domain"] != sender_domain
        ]
        if mismatched_reply_domains:
            reply_to_mismatch = True
            target_domain = mismatched_reply_domains[0]
            domain_comparison = {
                "status": "mismatch",
                "message": (
                    f"From domain ({sender_domain}) and Reply-To domain ({target_domain}) differ."
                ),
            }
            signals.append(
                {
                    "type": "rule",
                    "source": "header",
                    "severity": "high",
                    "points": 25,
                    "title": "From and Reply-To domains differ",
                    "matched": f"From: {sender_domain} | Reply-To: {target_domain}",
                    "description": (
                        f"Replies are directed to '{target_domain}', which differs from the "
                        f"sender domain '{sender_domain}'."
                    ),
                }
            )
        else:
            domain_comparison = {
                "status": "match",
                "message": f"From and Reply-To domains match ({sender_domain}).",
            }
    else:
        domain_comparison = {
            "status": "insufficient_data",
            "message": "Insufficient sender information to compare domains.",
        }

    # B. Urgency language (subject / visible body prose)
    urgent_matches, urgent_source = _find_matched_terms(
        _URGENT_PATTERNS, subject_text, body_text_no_urls
    )
    if urgent_matches and urgent_source:
        matched_str = ", ".join(urgent_matches[:4])
        signals.append(
            {
                "type": "rule",
                "source": urgent_source,
                "severity": "medium",
                "points": 10,
                "title": "Urgency language",
                "matched": matched_str,
                "description": (
                    f"Message {urgent_source} contains urgency pressure indicators: {matched_str}."
                ),
            }
        )

    # C. Credential or payment wording (subject / visible body prose)
    cred_matches, cred_source = _find_matched_terms(
        _CREDENTIAL_PATTERNS, subject_text, body_text_no_urls
    )
    if cred_matches and cred_source:
        matched_str = ", ".join(cred_matches[:4])
        signals.append(
            {
                "type": "rule",
                "source": cred_source,
                "severity": "medium",
                "points": 10,
                "title": "Credential or payment wording",
                "matched": matched_str,
                "description": (
                    f"Message {cred_source} contains credential or payment terminology: {matched_str}."
                ),
            }
        )

    # D. Sensitive-action wording in message content (subject / visible body prose)
    sensitive_matches, sensitive_source = _find_matched_terms(
        _SENSITIVE_ACTION_PATTERNS, subject_text, body_text_no_urls
    )
    if sensitive_matches and sensitive_source:
        matched_str = ", ".join(sensitive_matches[:4])
        signals.append(
            {
                "type": "rule",
                "source": sensitive_source,
                "severity": "medium",
                "points": 8,
                "title": "Sensitive-action wording",
                "matched": matched_str,
                "description": (
                    f"Message {sensitive_source} contains account, sign-in, or verification action "
                    f"wording: {matched_str}."
                ),
            }
        )

    if len(urls) > 3:
        signals.append(
            {
                "type": "rule",
                "source": "body",
                "severity": "low",
                "points": 5,
                "title": "Multiple links",
                "matched": f"{len(urls)} distinct URLs",
                "description": f"The message contains {len(urls)} distinct extracted links.",
            }
        )

    return {
        "from": from_display,
        "sender_name": sender_name,
        "sender_address": sender_address,
        "sender_domain": sender_domain,
        "to": to_display,
        "recipient_addresses": recipient_addresses,
        "reply_to": reply_to_display,
        "reply_to_address": reply_to_address,
        "reply_to_domain": reply_domain,
        "reply_to_mismatch": reply_to_mismatch,
        "domain_comparison": domain_comparison,
        "subject": subject,
        "date": date_display,
        "date_iso": date_iso,
        "message_id": message_id,
        "urls": urls,
        "signals": signals,
    }
