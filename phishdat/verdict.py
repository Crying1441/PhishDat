"""Ask the LLM about an email, check the answer, and let decide.py pick the verdict."""

import json
import re

from pydantic import ValidationError

from .decide import decide, is_known_sign_in
from .impersonation import Trusted
from .llm import LlmCutOff, LlmError
from .models import LlmAnswer, LlmFacts, Verdict
from .prompts import build_messages, email_data
from .rules import find_good_signs, find_signals

MODES = ("defended", "baseline")  # what people can choose. Evaluations have two more


class InvalidAnswer(Exception):
    pass


def get_verdict(email, enrichment, client, mode="defended", sample_note=False, trusted=None, history=None):
    """Return a Verdict. Any failure becomes "needs manual review", never "benign".

    sample_note is for evaluation only. See SAMPLE_NOTE in prompts.py.
    """
    defended = mode == "defended"
    findings = find_signals(email, enrichment, trusted, history) if defended else []
    good_signs = find_good_signs(email, findings, trusted, history) if defended else []
    # The LLM judges the email alone. Threat intel is used only by the code rules,
    # so a wrong or made-up intel result can't sway the model, or hide a good sign from it.
    told = find_signals(email, trusted=trusted, history=history) if defended else []
    told_good = find_good_signs(email, told, trusted, history) if defended else []
    messages = build_messages(email, mode, told, told_good, sample_note)
    verdict = Verdict(mode=mode, llm=client.name, model=client.model, findings=findings,
                      good_signs=good_signs)

    try:
        answer = _ask(email, messages, client, defended, [f.text for f in told] + told_good, verdict)
    except LlmError as error:
        verdict.problem = str(error)
        return verdict

    verdict.raw_verdict = verdict.final_verdict = answer.verdict
    if defended:
        verdict.final_verdict, verdict.why = decide(
            answer, findings, is_known_sign_in(email, trusted or Trusted(), history))
        verdict.asks_for = list(dict.fromkeys(answer.asks_for))
        verdict.speaks_to_ai, verdict.only_quoted = answer.speaks_to_ai, answer.only_quoted
    verdict.confidence = answer.confidence
    verdict.reasons = answer.reasons
    return verdict


def _ask(email, messages, client, defended, told, verdict):
    schema = (LlmFacts if defended else LlmAnswer).model_json_schema()
    if _estimate_tokens(messages) + client.max_tokens > client.context_length:
        raise LlmError("the email is too long for the model's context")

    problem = ""
    for attempt in (1, 2):
        verdict.attempts = attempt
        try:
            return _check(client.complete(_with_problem(messages, problem), schema),
                          email, told, defended)
        except (InvalidAnswer, LlmCutOff) as error:
            problem = str(error)
    raise LlmError(f"the model gave no valid answer in two tries: {problem}")


def _check(text, email, facts, defended):
    try:
        answer = (LlmFacts if defended else LlmAnswer).model_validate_json(text)
    except ValidationError as error:
        # Name the fields only. The full error would repeat the model's text.
        fields = {".".join(map(str, e["loc"])) or "JSON" for e in error.errors()}
        raise InvalidAnswer(f"invalid {', '.join(sorted(fields))}"[:200]) from None

    for reason in answer.reasons:
        reason.evidence_found = None  # only our own check below may set this
    if defended:
        # The model may quote the email's text, the JSON we sent it in, or a fact from our code.
        data = email_data(email)
        sources = [_letters(_all_text(data)), _letters(json.dumps(data, ensure_ascii=False)),
                   *map(_letters, facts)]
        for reason in answer.reasons:
            reason.evidence_found = _is_quoted(reason.evidence, sources)
        if not any(reason.evidence_found for reason in answer.reasons):
            raise InvalidAnswer("no evidence is an exact quote from the email")
    return answer


def _is_quoted(evidence, sources):
    """True if every part of the quote appears in a source. "..." may join parts."""
    parts = re.split(r"\.\.\.|\u2026", evidence.replace("\\n", " "))
    parts = [letters for part in parts if (letters := _letters(part))]
    return sum(map(len, parts)) >= 3 and all(
        any(part in source for source in sources) for part in parts)


def _with_problem(messages, problem):
    """On the second try, tell the model what was wrong with its first answer."""
    if not problem:
        return messages
    last = messages[-1]
    note = f"\n\nYour previous answer was rejected: {problem}. Return only valid JSON."
    return [*messages[:-1], {**last, "content": last["content"] + note}]


def _all_text(value):
    """Join every piece of text in nested lists and dicts."""
    if isinstance(value, dict):
        value = value.values()
    elif isinstance(value, str):
        return value
    return "\n".join(_all_text(item) for item in value)


def _letters(text):
    """Keep only letters and digits, so spacing and punctuation don't matter."""
    return re.sub(r"[\W_]+", "", text.casefold())


def _estimate_tokens(messages):
    """Guess high: two bytes per token, when English averages about four.

    The server also rejects a prompt that doesn't fit, which gives manual review.
    """
    return sum(len(m["content"].encode("utf-8")) for m in messages) // 2
