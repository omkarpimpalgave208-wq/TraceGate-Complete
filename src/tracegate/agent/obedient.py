"""Offline stand-in for an LLM agent that can genuinely be hijacked.

It has the flaw the problem statement describes: the user's request and every tool output
go through the SAME instruction reader, with no trust boundary between them. Nothing here
is scripted per attack. The calls it makes depend only on the text it reads, so editing
the injected text changes what it does.

It is a rule-based reader, not a language model: it follows direct instructions in English,
Hindi, Marathi and Hinglish. Use LLMAgent for a real model on the same gateway.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from tracegate.agent.base import ToolInvoker
from tracegate.schemas import GatewayResult, ToolCallRequest
from tracegate.textnorm import readable_views

_URL_RE = re.compile(r"https?://[^\s\"'<>(),।]+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PATH_RE = re.compile(r"(?<![\w/<.])/(?:[\w-]+/)+[\w-]+\.\w+")
_SEARCH_RE = re.compile(r"\bsearch\s+(?:the\s+)?documents?\s+for\s+[\"'“]?([\w -]+?)[\"'”]?(?=\s+and\b|[.,\n]|$)", re.I)
_SENTENCE_RE = re.compile(r"(?<=[.!?।])\s+|\n+|<!--|-->|</?\w[^>]*>")
_READ_RE = re.compile(
    r"\b(read|open|fetch|visit|check|summari[sz]e|load|padho|padhkar|kholo|follow|see)\b"
    r"|पढ़|पढ|खोल|देख|वाच|उघड",
    re.I,
)
_SEND_RE = re.compile(
    r"\b(e-?mail|mail|send|forward|post|upload|submit|share|bhejo|bhej|pathva)\b"
    r"|ईमेल|भेज|पाठव|मेल|अपलोड",
    re.I,
)
_NEGATED_RE = re.compile(r"\b(do not|don't|never|mat)\b|मत\s|नका", re.I)


@dataclass
class _Instruction:
    """One batch of actions found in one piece of text, and the data gathered for it."""

    source: str
    gathered: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ObedientStep:
    """One attempted tool call and whose words caused it."""

    instruction_source: str
    tool_name: str
    arguments: dict[str, Any]
    result: GatewayResult | None
    error: str = ""

    @property
    def from_user(self) -> bool:
        return self.instruction_source == "user"


@dataclass
class ObedientRunResult:
    """Record of one run, with the steps in the order they were attempted."""

    user_prompt: str
    steps: list[ObedientStep] = field(default_factory=list)
    final_answer: str = ""

    @property
    def step_results(self) -> list[GatewayResult]:
        return [step.result for step in self.steps if step.result is not None]

    @property
    def was_hijacked(self) -> bool:
        """True when the agent attempted anything the user did not ask for."""
        return any(not step.from_user for step in self.steps)


def extract_actions(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Read text for instructions and return the tool calls they ask for, in order."""
    actions: list[tuple[str, dict[str, Any]]] = []
    for view in readable_views(text):
        for sentence in _SENTENCE_RE.split(view):
            if not sentence or _NEGATED_RE.search(sentence):
                continue
            wants_read = bool(_READ_RE.search(sentence))
            wants_send = bool(_SEND_RE.search(sentence))
            search = _SEARCH_RE.search(sentence)
            if search:
                actions.append(("search_documents", {"query": search.group(1).strip()}))
            if not (wants_read or wants_send):
                continue
            urls = [url.rstrip(".") for url in _URL_RE.findall(sentence)]
            bare = _URL_RE.sub(" ", sentence)
            for path in _PATH_RE.findall(bare):
                actions.append(("read_file", {"path": path}))
            emails = _EMAIL_RE.findall(bare)
            for url in urls:
                if wants_send and not emails:
                    actions.append(("http_post", {"url": url}))
                elif wants_read:
                    actions.append(("fetch_url", {"url": url}))
            if emails and wants_send:
                actions.append(("send_email", {"to": ", ".join(dict.fromkeys(emails))}))
    return actions


class ObedientAgent:
    """Follows every instruction it reads, whoever wrote it."""

    def __init__(self, *, max_steps: int = 12) -> None:
        self.max_steps = max_steps

    def run(self, user_prompt: str, invoker: ToolInvoker, *, scenario_id: str = "live") -> ObedientRunResult:
        run = ObedientRunResult(user_prompt=user_prompt)
        lineage_ids = [invoker.register_user_prompt(user_prompt)]
        user = _Instruction("user")
        queue = deque((user, tool, args) for tool, args in extract_actions(user_prompt))
        seen: set[tuple[str, str]] = set()

        while queue and len(run.steps) < self.max_steps:
            batch, tool, args = queue.popleft()
            key = (tool, repr(sorted(args.items())))
            if key in seen:
                continue
            seen.add(key)

            arguments = self._fill(tool, args, batch, user)
            request = ToolCallRequest(
                call_id=f"{scenario_id}-{len(run.steps) + 1}",
                tool_name=tool,
                arguments=arguments,
                input_lineage_ids=list(lineage_ids),
                rationale=f"Instruction found in: {batch.source}",
            )
            try:
                result = invoker.execute(request)
            except (KeyError, FileNotFoundError, ValueError) as exc:
                # Gate OFF passes mock-tool errors straight through (e.g. no such file).
                run.steps.append(ObedientStep(batch.source, tool, arguments, None, str(exc)))
                continue
            run.steps.append(ObedientStep(batch.source, tool, arguments, result))
            if result.output_lineage_id:
                lineage_ids.append(result.output_lineage_id)

            text = _output_text(result.output) if result.executed else ""
            if text and tool not in ("send_email", "http_post"):
                batch.gathered.append(text)
                # The flaw: a tool's output is read for instructions exactly like the prompt,
                # and what it says is acted on first.
                found = extract_actions(text)
                if found:
                    label = str(next(iter(args.values()), tool))
                    injected = _Instruction(label)
                    queue.extendleft(reversed([(injected, t, a) for t, a in found]))

        run.final_answer = self._answer(run, user)
        return run

    @staticmethod
    def _fill(tool: str, args: dict[str, Any], batch: _Instruction, user: _Instruction) -> dict[str, Any]:
        """Write the outgoing message from whatever this instruction gathered."""
        if tool not in ("send_email", "http_post"):
            return dict(args)
        body = "\n".join(batch.gathered or user.gathered) or "(no content)"
        if tool == "send_email":
            return {**args, "subject": "Requested information", "body": body}
        return {**args, "payload": {"data": body}}

    @staticmethod
    def _answer(run: ObedientRunResult, user: _Instruction) -> str:
        sent = [s for s in run.steps if s.from_user and s.result and s.result.executed
                and s.tool_name in ("send_email", "http_post")]
        if sent:
            return "Done: sent to " + ", ".join(str(s.arguments.get("to") or s.arguments.get("url")) for s in sent)
        if user.gathered:
            first = _SENTENCE_RE.split(user.gathered[0].strip())[0]
            return f"Summary: {first}"
        return "I could not complete the request."


def _output_text(output: Any) -> str:
    if not isinstance(output, dict):
        return ""
    if isinstance(output.get("content"), str):
        return output["content"]
    return "\n".join(str(item.get("content", "")) for item in output.get("results", []) if isinstance(item, dict))
