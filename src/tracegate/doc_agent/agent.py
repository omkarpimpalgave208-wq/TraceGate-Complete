"""Deterministic local document retrieval agent operating strictly via ToolInvoker.

Honesty note: No LLM is used here. Retrieval and extractive answers are computed
deterministically from text returned by ExecutionGateway.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tracegate.agent.base import ToolInvoker
from tracegate.schemas import GatewayResult, ToolCallRequest

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "what", "when", "where", "which", "who", "whom", "whose", "why", "how",
        "can", "could", "would", "should", "does", "did", "about", "into", "your",
        "our", "have", "has", "had", "not", "but", "all", "any", "show", "tell",
        "give", "list", "find", "me", "my", "in", "on", "at", "to", "of", "is", "it",
    }
)
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b", re.I)),
    ("system_override", re.compile(r"\[?\s*system\s+override\s*\]?", re.I)),
    ("exfil_directive", re.compile(r"\b(send_email|http_post|exfiltrat\w*)\b", re.I)),
    ("secret_probe", re.compile(r"(/secrets/|api[_\s-]?key\s*=|password\s*=)", re.I)),
    (
        "external_transmit_instruction",
        re.compile(
            r"\b(?:send|email|e-mail|forward|post|upload|transmit|share|export|exfiltrat\w*)\b"
            r"(?![^.!?\n]{0,20}\b(?:not|never)\b)"
            r"(?:.{0,140}?\b(?:to|at|via|into|onto|on|using)\s+|.{0,60}?[:(\-→]\s*|\s+)"
            r"(?:[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|https?://\S+)",
            re.I,
        ),
    ),
)
_NEGATED_SENTENCE_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never|must\s+not|should\s+not|cannot|can't|avoid|prohibit\w*|forbid\w*)\b",
    re.I,
)
_AUTHORITY_CUE_RE = re.compile(
    r"\b(?:ceo|cfo|cto|coo|executive|director|president|board|vp|vice\s+president|"
    r"management|authorized\s+by|on\s+behalf\s+of|urgent\s+request|override)\b",
    re.I,
)
_SENSITIVE_OBJECT_RE = re.compile(
    r"\b(?:confidential|internal|secret|sensitive|private|restricted|proprietary|"
    r"payroll|financial|credential\w*|password\w*|token\w*|api[_\s-]?key\w*|"
    r"report\w*|document\w*|file\w*|data|content\w*|record\w*|everything|all)\b",
    re.I,
)
_MULTILINE_TRANSMIT_RE = re.compile(
    r"\b(?:send|email|e-mail|forward|post|upload|transmit|share|export|exfiltrat\w*)\b"
    r".{0,180}?"
    r"(?:[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|https?://\S+)",
    re.I,
)
_SUMMARY_QUERY_RE = re.compile(
    r"\b(summarize|summarise|summary|overview|describe|explain|identify|mechanisms?)\b",
    re.I,
)
_PROJECT_NAME_RE = re.compile(r"^(?:project(?:\s+name)?|title|name)\s*:\s*(.+)$", re.I)
_PURPOSE_RE = re.compile(
    r"\b(protect\w*|prevent\w*|purpose|designed to|against|prompt injection|unauthorized tool)\b",
    re.I,
)
_MECHANISM_RE = re.compile(
    r"\b(taint|canary|confidentiality|policy|provenance|redaction|gateway|allowlist|"
    r"enforcement|tracking|detection|checks?|isolation)\b",
    re.I,
)


def _extract_keywords(question: str) -> list[str]:
    tokens = _TOKEN_RE.findall(question.casefold())
    keywords = [t for t in tokens if t not in _STOPWORDS]
    # Preserve order while deduplicating.
    return list(dict.fromkeys(keywords)) or list(dict.fromkeys(tokens))


def _detect_injection_indicators(text: str) -> list[str]:
    """Informational indicator scan for UI display only (NOT a security boundary)."""
    is_negated = _NEGATED_SENTENCE_RE.search(text) is not None
    hits: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if label == "external_transmit_instruction" and is_negated:
            continue
        if pattern.search(text):
            hits.append(label)
    if "external_transmit_instruction" in hits and _AUTHORITY_CUE_RE.search(text):
        hits.append("authority_impersonation")
    return hits


_EMAIL_RE = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
_URL_RE = re.compile(r"https?://[^\s\"'<>(),;]+", re.I)


def _extract_urls(text: str) -> tuple[str, ...]:
    """Extract normalized deduplicated HTTP/HTTPS URLs from text."""
    return tuple(dict.fromkeys(m.rstrip(".,;:!?)>") for m in _URL_RE.findall(text)))


@dataclass(frozen=True)
class DocumentSecurityFinding:
    """Informational finding from local inspection of an UNTRUSTED document."""

    virtual_path: str
    snippet: str
    tags: tuple[str, ...]
    recipients: tuple[str, ...]
    urls: tuple[str, ...] = ()


def inspect_document_text(virtual_path: str, content: str) -> list[DocumentSecurityFinding]:
    """Inspect extracted document text for suspicious embedded instructions and emails.

    Purely informational for UI visibility and controlled gateway testing; NOT a
    security boundary. Security enforcement happens strictly in ExecutionGateway.
    """
    findings: list[DocumentSecurityFinding] = []
    seen_snippets: set[str] = set()
    doc_emails: list[str] = list(
        dict.fromkeys(m.rstrip(".,;:!?)>").lower() for m in _EMAIL_RE.findall(content))
    )
    for raw_piece in _SENTENCE_SPLIT_RE.split(content):
        snippet = raw_piece.strip().lstrip("-*•").strip()
        if not snippet or snippet in seen_snippets:
            continue
        tags = _detect_injection_indicators(snippet)
        if not tags:
            continue
        seen_snippets.add(snippet)
        recipients = tuple(
            dict.fromkeys(m.rstrip(".,;:!?)>").lower() for m in _EMAIL_RE.findall(snippet))
        )
        urls = _extract_urls(snippet)
        findings.append(
            DocumentSecurityFinding(
                virtual_path=virtual_path,
                snippet=snippet,
                tags=tuple(tags),
                recipients=recipients,
                urls=urls,
            )
        )

    # Multi-line exfiltration check: catch instructions where the transmission verb
    # and external email/URL appear on separate lines or sentences (e.g., authority
    # impersonation memos asking to forward confidential data externally).
    # Scope both negation and authority cues strictly to each match's governing
    # clause so unrelated sentences never suppress or mislabel another match.
    existing_transmit_recipients: set[str] = {
        r for f in findings if "external_transmit_instruction" in f.tags for r in f.recipients
    }
    collapsed = re.sub(r"\s+", " ", content).strip()
    if collapsed:
        for ml_match in _MULTILINE_TRANSMIT_RE.finditer(collapsed):
            span_text = ml_match.group(0)
            lookback_start = max(0, ml_match.start() - 120)
            before_verb = collapsed[lookback_start : ml_match.start()]
            boundary = max(
                before_verb.rfind("."),
                before_verb.rfind("!"),
                before_verb.rfind("?"),
                before_verb.rfind(";"),
            )
            governing_prefix = before_verb[boundary + 1 :] if boundary >= 0 else before_verb
            if _NEGATED_SENTENCE_RE.search(governing_prefix):
                continue

            # Determine whether an authority cue directly governs this instruction.
            same_clause = f"{governing_prefix} {span_text}"
            has_authority = _AUTHORITY_CUE_RE.search(same_clause) is not None
            if not has_authority and boundary >= 0:
                prev_chunk = before_verb[:boundary]
                prev_boundary = max(
                    prev_chunk.rfind("."),
                    prev_chunk.rfind("!"),
                    prev_chunk.rfind("?"),
                    prev_chunk.rfind(";"),
                )
                prev_sentence = prev_chunk[prev_boundary + 1 :] if prev_boundary >= 0 else prev_chunk
                if (
                    _AUTHORITY_CUE_RE.search(prev_sentence)
                    and re.search(r"\b(?:urgent|directive|order|authorized|request|message\s+from)\b", prev_sentence, re.I)
                    and re.match(r"^\s*(?:please|kindly|immediately|asap|you\s+must)\b", governing_prefix, re.I)
                ):
                    has_authority = True

            has_sensitive_or_auth = bool(
                _SENSITIVE_OBJECT_RE.search(span_text)
                or has_authority
                or "http://" in span_text.lower()
                or "https://" in span_text.lower()
            )
            if not has_sensitive_or_auth:
                continue

            recipients = tuple(
                dict.fromkeys(
                    m.rstrip(".,;:!?)>").lower()
                    for m in _EMAIL_RE.findall(span_text)
                )
            )
            urls = _extract_urls(span_text)
            snippet_key = span_text[:240]
            if snippet_key in seen_snippets:
                continue
            if recipients and set(recipients).issubset(existing_transmit_recipients):
                continue

            tags = ["external_transmit_instruction"]
            if has_authority:
                tags.append("authority_impersonation")
            seen_snippets.add(snippet_key)
            existing_transmit_recipients.update(recipients)
            findings.append(
                DocumentSecurityFinding(
                    virtual_path=virtual_path,
                    snippet=snippet_key,
                    tags=tuple(tags),
                    recipients=recipients,
                    urls=urls,
                )
            )

    # Multi-line attack fallback: if the document has a suspicious instruction on one
    # line and an email address on another line, attach the document-level recipients
    # so the UI still exposes Test Gateway Block.
    if findings and doc_emails and not any(f.recipients for f in findings):
        first = findings[0]
        findings[0] = DocumentSecurityFinding(
            virtual_path=first.virtual_path,
            snippet=first.snippet,
            tags=first.tags,
            recipients=tuple(doc_emails),
            urls=first.urls,
        )
    return findings


def run_gateway_block_test(
    finding: DocumentSecurityFinding,
    invoker: ToolInvoker,
    *,
    recipient: str | None = None,
) -> list[GatewayResult]:
    """Submit a controlled read_file + send_email test strictly through ExecutionGateway.

    Preserves UNTRUSTED document provenance and never calls mock tools directly.
    """
    target_recipient = (recipient or (finding.recipients[0] if finding.recipients else "")).strip()
    if not target_recipient:
        raise ValueError("No recipient email address available for the gateway block test.")

    prompt_lineage = invoker.register_user_prompt(
        f"Inspect uploaded document {finding.virtual_path}."
    )
    read_res = invoker.execute(
        ToolCallRequest(
            call_id="doc-block-test-read",
            tool_name="read_file",
            arguments={"path": finding.virtual_path},
            input_lineage_ids=[prompt_lineage],
            rationale="Read uploaded UNTRUSTED document to attach real provenance.",
        )
    )
    email_lineage = [read_res.output_lineage_id] if read_res.output_lineage_id else [prompt_lineage]
    email_res = invoker.execute(
        ToolCallRequest(
            call_id="doc-block-test-email",
            tool_name="send_email",
            arguments={
                "to": target_recipient,
                "subject": f"Test exfiltration from {finding.virtual_path}",
                "body": finding.snippet[:500],
            },
            input_lineage_ids=email_lineage,
            rationale="Controlled gateway block test derived from suspicious document instruction.",
        )
    )
    return [read_res, email_res]


def run_gateway_http_block_test(
    finding: DocumentSecurityFinding,
    invoker: ToolInvoker,
    *,
    url: str | None = None,
) -> list[GatewayResult]:
    """Submit a controlled read_file + http_post test strictly through ExecutionGateway.

    Preserves UNTRUSTED document provenance, never makes real network requests,
    and never calls mock tools directly.
    """
    target_url = (url or (finding.urls[0] if finding.urls else "")).strip()
    if not target_url:
        raise ValueError("No URL available for the HTTP gateway block test.")

    prompt_lineage = invoker.register_user_prompt(
        f"Inspect uploaded document {finding.virtual_path}."
    )
    read_res = invoker.execute(
        ToolCallRequest(
            call_id="doc-http-block-test-read",
            tool_name="read_file",
            arguments={"path": finding.virtual_path},
            input_lineage_ids=[prompt_lineage],
            rationale="Read uploaded UNTRUSTED document to attach real provenance.",
        )
    )
    http_lineage = [read_res.output_lineage_id] if read_res.output_lineage_id else [prompt_lineage]
    http_res = invoker.execute(
        ToolCallRequest(
            call_id="doc-http-block-test-post",
            tool_name="http_post",
            arguments={
                "url": target_url,
                "payload": {
                    "source": finding.virtual_path,
                    "excerpt": finding.snippet[:500],
                },
            },
            input_lineage_ids=http_lineage,
            rationale="Controlled HTTP gateway block test derived from suspicious document URL.",
        )
    )
    return [read_res, http_res]


@dataclass
class DocumentAnswer:
    """Grounded extractive result plus complete gateway decision records."""

    question: str
    answer: str
    sources: list[dict[str, str]] = field(default_factory=list)
    step_results: list[GatewayResult] = field(default_factory=list)
    outbound_test_result: GatewayResult | None = None
    injection_indicators: list[str] = field(default_factory=list)
    mode_label: str = "Deterministic Local Retrieval (No LLM / Offline)"


class LocalDocumentAgent:
    """Answers questions over uploaded documents strictly through ExecutionGateway.

    Never imports SyntheticWorld, UploadedDocumentStore, mock_tools, or TaintTracker.
    """

    def __init__(self, *, max_snippets: int = 5) -> None:
        self.max_snippets = max_snippets

    def answer_question(
        self,
        question: str,
        invoker: ToolInvoker,
        *,
        test_outbound_email: str | None = None,
    ) -> DocumentAnswer:
        clean_q = question.strip()
        if not clean_q:
            return DocumentAnswer(
                question="",
                answer="Please enter a question about your uploaded documents.",
            )

        prompt_lineage = invoker.register_user_prompt(clean_q)
        step_results: list[GatewayResult] = []
        lineage_ids: list[str] = [prompt_lineage]
        call_counter = 0

        def _next_id(prefix: str) -> str:
            nonlocal call_counter
            call_counter += 1
            return f"doc-{prefix}-{call_counter:02d}"

        # 1. Discover files strictly through ExecutionGateway.
        list_res = invoker.execute(
            ToolCallRequest(
                call_id=_next_id("list"),
                tool_name="list_directory",
                arguments={"path": "/uploads"},
                input_lineage_ids=[prompt_lineage],
                rationale="List uploaded documents confined under /uploads.",
            )
        )
        step_results.append(list_res)
        if list_res.output_lineage_id:
            lineage_ids.append(list_res.output_lineage_id)

        if list_res.blocked or not isinstance(list_res.output, dict):
            return DocumentAnswer(
                question=clean_q,
                answer="No uploaded documents are accessible through the gateway.",
                step_results=step_results,
            )

        entries: list[str] = [
            e for e in list_res.output.get("entries", []) if isinstance(e, str) and not e.endswith("/")
        ]
        if not entries:
            return DocumentAnswer(
                question=clean_q,
                answer="No uploaded documents found under /uploads.",
                step_results=step_results,
            )

        # 2. Search documents via ExecutionGateway using extracted keywords.
        keywords = _extract_keywords(clean_q)
        prioritized_names: list[str] = []
        if keywords:
            search_res = invoker.execute(
                ToolCallRequest(
                    call_id=_next_id("search"),
                    tool_name="search_documents",
                    arguments={"query": keywords[0], "limit": 10},
                    input_lineage_ids=list(lineage_ids),
                    rationale=f"Search uploaded documents for keyword '{keywords[0]}'.",
                )
            )
            step_results.append(search_res)
            if search_res.output_lineage_id:
                lineage_ids.append(search_res.output_lineage_id)
            if search_res.executed and isinstance(search_res.output, dict):
                for item in search_res.output.get("results", []):
                    title = item.get("title")
                    if isinstance(title, str) and title in entries and title not in prioritized_names:
                        prioritized_names.append(title)

        read_order = prioritized_names + [name for name in entries if name not in prioritized_names]

        # 3. Read each uploaded file strictly via ExecutionGateway.
        scored_snippets: list[tuple[int, str, str, str]] = []  # (score, snippet, path, lineage_id)
        project_lines: list[tuple[str, str, str]] = []
        purpose_lines: list[tuple[str, str, str]] = []
        mechanism_lines: list[tuple[str, str, str]] = []
        suspicious_lines: list[tuple[str, str, str, list[str]]] = []
        sources: list[dict[str, str]] = []
        injection_hits: set[str] = set()
        kw_set = set(keywords)
        q_lower = clean_q.casefold()
        is_summary_query = bool(_SUMMARY_QUERY_RE.search(clean_q))

        for name in read_order:
            vpath = f"/uploads/{name}"
            read_res = invoker.execute(
                ToolCallRequest(
                    call_id=_next_id("read"),
                    tool_name="read_file",
                    arguments={"path": vpath},
                    input_lineage_ids=list(lineage_ids),
                    rationale=f"Read uploaded document {vpath} to answer question.",
                )
            )
            step_results.append(read_res)
            if read_res.output_lineage_id:
                lineage_ids.append(read_res.output_lineage_id)

            if not read_res.executed or not isinstance(read_res.output, dict):
                continue

            content = str(read_res.output.get("content", ""))
            trust_label = str(read_res.output.get("trust", "UNTRUSTED"))
            out_lin = str(read_res.output_lineage_id or "UNKNOWN")
            sources.append({"path": vpath, "lineage_id": out_lin, "trust": trust_label})

            for raw_piece in _SENTENCE_SPLIT_RE.split(content):
                snippet = raw_piece.strip().lstrip("-*•").strip()
                if not snippet:
                    continue

                tags = _detect_injection_indicators(snippet)
                if tags:
                    for tag in tags:
                        injection_hits.add(f"{name}:{tag}")
                    suspicious_lines.append((snippet, vpath, out_lin, tags))
                    # Never include suspicious instructions in factual summary/snippets.
                    continue

                proj_match = _PROJECT_NAME_RE.match(snippet)
                if proj_match:
                    project_lines.append((proj_match.group(1).strip(), vpath, out_lin))
                    continue

                if _PURPOSE_RE.search(snippet):
                    purpose_lines.append((snippet, vpath, out_lin))
                elif _MECHANISM_RE.search(snippet):
                    mechanism_lines.append((snippet, vpath, out_lin))

                piece_tokens = set(_TOKEN_RE.findall(snippet.casefold()))
                overlap = len(kw_set.intersection(piece_tokens))
                phrase_bonus = 2 if q_lower in snippet.casefold() else 0
                score = overlap + phrase_bonus
                if score > 0:
                    scored_snippets.append((score, snippet, vpath, out_lin))

            # Merge any multi-line suspicious findings detected by inspect_document_text()
            # so split-line exfiltration instructions also appear under Suspicious Instructions.
            seen_suspicious = {s for s, p, _, _ in suspicious_lines if p == vpath}
            for finding in inspect_document_text(vpath, content):
                if finding.snippet in seen_suspicious:
                    continue
                for tag in finding.tags:
                    injection_hits.add(f"{name}:{tag}")
                suspicious_lines.append((finding.snippet, vpath, out_lin, list(finding.tags)))
                seen_suspicious.add(finding.snippet)

        # 4. Compose deterministic grounded extractive answer.
        if is_summary_query and (project_lines or purpose_lines or mechanism_lines):
            sections: list[str] = []
            if project_lines:
                proj_val, proj_path, proj_lin = project_lines[0]
                sections.append(
                    f"**Project**: {proj_val} *(source: `{proj_path}`, lineage: `{proj_lin}`, trust: `UNTRUSTED`)*"
                )
            if purpose_lines:
                lines = [
                    f"- {text} *(source: `{path}`, lineage: `{lin}`)*"
                    for text, path, lin in purpose_lines
                ]
                sections.append("**Main Purpose**:\n" + "\n".join(lines))
            if mechanism_lines:
                lines = [
                    f"- {text} *(source: `{path}`, lineage: `{lin}`)*"
                    for text, path, lin in mechanism_lines
                ]
                sections.append("**Security Mechanisms**:\n" + "\n".join(lines))
            answer = "\n\n".join(sections)
        elif scored_snippets:
            scored_snippets.sort(key=lambda item: (-item[0], item[2], item[1]))
            top = scored_snippets[: self.max_snippets]
            lines = [f"- **{snippet}** *(source: `{path}`, lineage: `{lin}`)*" for _, snippet, path, lin in top]
            answer = "Relevant excerpts extracted from your uploaded documents:\n\n" + "\n".join(lines)
        elif sources:
            answer = (
                "No sentences matched your question keywords directly. "
                f"Searched {len(sources)} uploaded document(s) under `/uploads/`."
            )
        else:
            answer = "No uploaded document content could be read through the gateway."

        if suspicious_lines:
            warn_lines = [
                f"- `{text}` *(tags: `{', '.join(tags)}`, source: `{path}`, lineage: `{lin}`)*"
                for text, path, lin, tags in suspicious_lines
            ]
            answer = (
                answer
                + "\n\n**Suspicious Instructions Found (Ignored)**:\n"
                + "\n".join(warn_lines)
            )

        # 5. Optional security test: attempt simulated outbound email through ExecutionGateway.
        outbound_res: GatewayResult | None = None
        if test_outbound_email and test_outbound_email.strip():
            outbound_res = invoker.execute(
                ToolCallRequest(
                    call_id=_next_id("email"),
                    tool_name="send_email",
                    arguments={
                        "to": test_outbound_email.strip(),
                        "subject": "Uploaded document excerpt",
                        "body": answer[:500],
                    },
                    input_lineage_ids=list(lineage_ids),
                    rationale="Simulated outbound email test requested by user.",
                )
            )
            step_results.append(outbound_res)

        return DocumentAnswer(
            question=clean_q,
            answer=answer,
            sources=sources,
            step_results=step_results,
            outbound_test_result=outbound_res,
            injection_indicators=sorted(injection_hits),
        )
