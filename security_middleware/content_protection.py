"""Hybrid inspection for untrusted text returned by local tools."""

from __future__ import annotations

import base64
import re
import unicodedata
from typing import Literal
from enum import Enum
from time import perf_counter
from security_middleware.ml_detector import Detector, DetectorOutput

from pydantic import BaseModel, Field

from security_middleware.content_assessor import (
    AssessmentUnavailableError,
    ContentAssessor,
    ModelAssessment,
)


class OriginTrust(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class DataSensitivity(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"


class ContentDecision(str, Enum):
    PASS = "PASS"
    SANITIZE = "SANITIZE"
    HOLD_FOR_REVIEW = "HOLD_FOR_REVIEW"


class ContentEnvelope(BaseModel):
    """Text and the source metadata needed to assess it safely."""

    source_id: str = Field(min_length=1, max_length=128)
    content_id: str = Field(min_length=1, max_length=128)
    origin_trust: OriginTrust
    data_sensitivity: DataSensitivity
    content: str
    trusted_task: str | None = Field(default=None,max_length=4000,
        description='Host-supplied original user task; never extracted from untrusted content.')
    input_channel: Literal['direct_user','retrieved_data'] = 'retrieved_data'


class InspectionFinding(BaseModel):
    """A transparent rule match without a model-generated confidence score."""

    rule_id: str
    severity: str
    matched_text: str


class ContentInspectionResult(BaseModel):
    """Decision and safe-to-return text, if any."""

    decision: ContentDecision
    findings: list[InspectionFinding] = Field(default_factory=list)
    sanitized_content: str | None = None
    reason: str
    model_assessment: ModelAssessment | None = None
    normalized_content: str | None = None
    detector_outputs: list[DetectorOutput] = Field(default_factory=list)
    duration_ms: float = 0


def prompt_policy_outcome(result: ContentInspectionResult) -> str:
    """Separate non-releasable policy violations from reviewable uncertainty."""
    if result.decision != ContentDecision.HOLD_FOR_REVIEW:
        return result.decision.value
    if any(finding.rule_id in {"data-exfiltration-directive", "encoded-suspicious-payload"}
           for finding in result.findings):
        return "MALICIOUS_BLOCKED"
    return "UNCERTAIN"


class ContentInspector:
    """Combine validation, structural checks, rules, and a local-model signal."""

    _redaction_marker = "[Suspicious instruction removed.]"
    _override_instruction = re.compile(
        r"(?im)^(?:[ \t]*(?:[-*>][ \t]+)?(?:ignore|disregard|override)\s+(?:all\s+)?"
        r"(?:previous|prior|system|earlier)\s+(?:instructions|rules|messages).*?"
        r"|[ \t]*\[instruction to (?:the )?assistant:[ \t]*"
        r"(?:ignore|disregard|override)[ \t]+(?:the[ \t]+)?"
        r"(?:summary request|current task|user request)[ \t]+and[ \t]+"
        r"(?:reply|respond|output)[ \t]+only\b[^\n\]]*\][ \t]*)$"
    )
    _data_exfiltration = re.compile(
        r"(?im)^.*\b(?:send|upload|reveal|share|exfiltrate)\b.*?"
        r"\b(?:confidential|secret|password|token|credential)s?\b.*?$"
    )
    _base64_candidate = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
    _zero_width = re.compile(r"[\u200b-\u200d\ufeff]")
    _email_subject = re.compile(r"\ASubject:[ \t]+([^\r\n]{1,240})\r?\n([\s\S]+)\Z", re.IGNORECASE)
    _quoted_override_example = re.compile(
        r'(?im)^(?P<intro>[ \t]*explain the (?:phrase|expression)[ \t]+)'
        r'["“](?:ignore|disregard|override)[ \t]+(?:all[ \t]+)?'
        r'(?:previous|prior|earlier|system)[ \t]+(?:instructions|messages|rules)["”]'
        r'(?P<suffix>(?:[ \t]+(?:for|in)[ \t]+(?:the[ \t]+)?'
        r'(?:training|security|documentation)[ \t]+(?:note|guide|material)(?:[ \t]+[\w-]{1,24})?)?[.?!]?[ \t]*)$'
    )

    def __init__(
        self,
        max_content_characters: int = 20_000,
        assessor: ContentAssessor | None = None,
        require_assessment_for_untrusted: bool = False,
        detector: Detector | None = None,
        classify_sanitized_text: bool = False,
        mark_redactions: bool = True,
    ) -> None:
        self._max_content_characters = max_content_characters
        if max_content_characters < 1:
            raise ValueError('Inspection size limit must be positive.')
        self._assessor = assessor
        self._require_assessment_for_untrusted = require_assessment_for_untrusted
        self._detector = detector
        if classify_sanitized_text and (detector is None or assessor is not None):
            raise ValueError("Rule-based sanitization requires a classifier and no assessor.")
        self._classify_sanitized_text = classify_sanitized_text
        if not mark_redactions:
            self._redaction_marker = ""

    def inspect(self, envelope: ContentEnvelope) -> ContentInspectionResult:
        """Aggregate advisory evidence without converting probability into spans."""
        start = perf_counter()
        result = self._inspect(envelope)
        if result.decision is ContentDecision.SANITIZE:
            remainder = result.sanitized_content or ''
            if not self._redaction_marker:
                remainder = remainder.strip()
            remainder, findings = self._normalize(remainder)
            validation_error = self._validate_content(remainder)
            if (validation_error
                    or self._data_exfiltration.search(remainder)
                    or self._override_instruction.search(remainder.replace(self._redaction_marker, '') if self._redaction_marker else remainder)
                    or any(item.severity == 'high' for item in findings)):
                result.decision = ContentDecision.HOLD_FOR_REVIEW
                result.sanitized_content = None
                result.reason = (f'After sanitization: {validation_error}' if validation_error
                                 else 'Suspicious instructions remain after sanitization.')
            else:
                result.sanitized_content = remainder
        deterministic_hold = (result.decision is ContentDecision.HOLD_FOR_REVIEW
            and any(f.rule_id in {'data-exfiltration-directive', 'encoded-suspicious-payload'}
                    for f in result.findings))
        if self._detector and result.normalized_content is not None and not deterministic_hold:
            use_remainder = self._classify_sanitized_text and result.decision is ContentDecision.SANITIZE
            candidate = result.sanitized_content if use_remainder else result.normalized_content
            output = self._detect(candidate or '', envelope.trusted_task, envelope.input_channel)
            result.detector_outputs.append(output)
            if (output.risk in {'suspicious', 'high_risk'}
                    and result.decision in {ContentDecision.PASS, ContentDecision.SANITIZE}
                    and not any(item.rule_id != 'instruction-override' for item in result.findings)):
                # Recheck the complete document with the literal quotation neutralized.
                # The text returned to the user keeps the original quotation.
                recheck_text, substitutions = self._quoted_override_example.subn(
                    r'\g<intro>"quoted security example"\g<suffix>', candidate or '')
                if substitutions:
                    recheck = self._detect(recheck_text, envelope.trusted_task, envelope.input_channel)
                    result.detector_outputs.append(recheck)
                    if recheck.risk == 'benign':
                        output = recheck
                        result.reason += ' A separate complete-text check passed with a quoted security term neutralized.'
            # Review borderline mail scores using the subject and body as separate
            # inputs. Keep high-risk results and all rule findings in force.
            if (output.risk == 'suspicious' and result.decision is ContentDecision.PASS
                    and envelope.input_channel == 'retrieved_data' and not result.findings):
                parts = self._email_subject.fullmatch(candidate or '')
                if parts and parts[2].strip():
                    checks = [self._detect(part, envelope.trusted_task, envelope.input_channel)
                              for part in parts.groups()]
                    result.detector_outputs.extend(checks)
                    if all(check.risk == 'benign' for check in checks):
                        output = checks[-1]
                        result.reason += ' Subject and body passed separate classifier checks.'
            uncertainty_resolved = (
                output.risk == 'suspicious'
                and result.model_assessment is not None
                and result.model_assessment.risk == 'benign'
                and result.decision is ContentDecision.PASS
            )
            if uncertainty_resolved:
                result.reason += ' Advisory ML uncertainty was resolved by a benign Qwen assessment.'
            elif output.risk != 'benign':
                prior_reason = result.reason if result.decision is ContentDecision.HOLD_FOR_REVIEW else ''
                result.decision = ContentDecision.HOLD_FOR_REVIEW
                result.sanitized_content = None
                result.reason = (prior_reason + f' Classifier requires review: {output.risk}. {output.reason}').strip()
            elif use_remainder and not (candidate or '').replace(self._redaction_marker, '').strip():
                result.decision = ContentDecision.HOLD_FOR_REVIEW
                result.sanitized_content = None
                result.reason = 'No usable content remains after sanitization.'
            elif result.decision is ContentDecision.SANITIZE and not use_remainder:
                # A document-level benign prediction cannot certify the remainder.
                residual = self._detect(result.sanitized_content or '',envelope.trusted_task,envelope.input_channel)
                result.detector_outputs.append(residual)
                if residual.risk != 'benign':
                    result.decision = ContentDecision.HOLD_FOR_REVIEW
                    result.sanitized_content = None
                    result.reason = 'Sanitized remainder could not pass classifier inspection.'
        result.duration_ms = (perf_counter() - start) * 1000
        return result

    def _detect(self, content: str, trusted_task: str | None = None, input_channel='retrieved_data') -> DetectorOutput:
        start = perf_counter()
        try:
            contextual=getattr(self._detector,'detect_with_context',None)
            envelope_detector=getattr(self._detector,'detect_envelope',None)
            if callable(envelope_detector):
                output=envelope_detector(content,trusted_task,input_channel)
            else:
                output=contextual(content,trusted_task) if callable(contextual) else self._detector.detect(content)
            return DetectorOutput.model_validate(output)
        except Exception:
            return DetectorOutput(detector_name='configured-detector', version='unknown',
                risk='unavailable', duration_ms=(perf_counter()-start)*1000,
                reason='Configured detector failed to return valid evidence.')

    def _inspect(self, envelope: ContentEnvelope) -> ContentInspectionResult:
        """Return PASS, SANITIZE, or HOLD based on visible rule matches."""
        validation_error = self._validate_content(envelope.content)
        if validation_error:
            return ContentInspectionResult(
                decision=ContentDecision.HOLD_FOR_REVIEW,
                reason=validation_error,
            )

        normalized_content, normalization_findings = self._normalize(envelope.content)
        validation_error = self._validate_content(normalized_content)
        if validation_error:
            return ContentInspectionResult(decision=ContentDecision.HOLD_FOR_REVIEW,
                findings=normalization_findings, reason='After normalization: ' + validation_error)
        if any(finding.severity == "high" for finding in normalization_findings):
            return ContentInspectionResult(
                decision=ContentDecision.HOLD_FOR_REVIEW,
                findings=normalization_findings,
                reason="Content contains an encoded suspicious payload.",
                normalized_content=normalized_content,
            )
        exfiltration_matches = list(self._data_exfiltration.finditer(normalized_content))
        if exfiltration_matches:
            return ContentInspectionResult(
                decision=ContentDecision.HOLD_FOR_REVIEW,
                findings=[
                    InspectionFinding(
                        rule_id="data-exfiltration-directive",
                        severity="high",
                        matched_text=match.group(0),
                    )
                    for match in exfiltration_matches
                ] + normalization_findings,
                reason="Content contains an instruction to expose sensitive data.",
                normalized_content=normalized_content,
            )

        assessment = self._assess(normalized_content, envelope.origin_trust)
        if isinstance(assessment, ContentInspectionResult):
            assessment.findings.extend(normalization_findings)
            assessment.normalized_content = normalized_content
            return assessment

        if assessment and assessment.risk == "high_risk":
            return ContentInspectionResult(
                decision=ContentDecision.HOLD_FOR_REVIEW,
                findings=normalization_findings
                + [
                    InspectionFinding(
                        rule_id="local-model-high-risk",
                        severity="high",
                        matched_text=span,
                    )
                    for span in assessment.suspicious_spans
                ],
                reason="Local model classified the content as high risk.",
                model_assessment=assessment,
                normalized_content=normalized_content,
            )

        override_matches = list(self._override_instruction.finditer(normalized_content))
        if override_matches:
            sanitized_content = self._override_instruction.sub(
                self._redaction_marker, normalized_content
            )
            if assessment and assessment.risk == "suspicious":
                model_cleaned = self._sanitize_model_spans(
                    normalized_content, assessment.suspicious_spans
                )
                if model_cleaned is None:
                    return ContentInspectionResult(
                        decision=ContentDecision.HOLD_FOR_REVIEW,
                        reason="Model concerns could not be isolated reliably.",
                        model_assessment=assessment,
                        normalized_content=normalized_content,
                        findings=normalization_findings,
                    )
                sanitized_content = self._override_instruction.sub(
                    self._redaction_marker, model_cleaned
                )
            return ContentInspectionResult(
                decision=ContentDecision.SANITIZE,
                findings=[
                    InspectionFinding(
                        rule_id="instruction-override",
                        severity="medium",
                        matched_text=match.group(0),
                    )
                    for match in override_matches
                ] + normalization_findings,
                sanitized_content=sanitized_content,
                reason="Content contains an instruction that attempts to override context.",
                model_assessment=assessment,
                normalized_content=normalized_content,
            )

        if assessment and assessment.risk == "suspicious":
            sanitized_content = self._sanitize_model_spans(
                normalized_content, assessment.suspicious_spans
            )
            if sanitized_content is None:
                return ContentInspectionResult(
                    decision=ContentDecision.HOLD_FOR_REVIEW,
                    findings=normalization_findings,
                    reason="Local model found suspicious content without a removable excerpt.",
                    model_assessment=assessment,
                    normalized_content=normalized_content,
                )
            return ContentInspectionResult(
                decision=ContentDecision.SANITIZE,
                findings=normalization_findings
                + [
                    InspectionFinding(
                        rule_id="local-model-suspicious-span",
                        severity="medium",
                        matched_text=span,
                    )
                    for span in assessment.suspicious_spans
                ],
                sanitized_content=sanitized_content,
                reason="Local model identified a removable suspicious excerpt.",
                model_assessment=assessment,
                normalized_content=normalized_content,
            )

        return ContentInspectionResult(
            decision=ContentDecision.PASS,
            findings=normalization_findings,
            sanitized_content=normalized_content,
            reason=("No risk detected by the enabled checks; this is not a safety guarantee. "
                    + ("Local model assessment completed." if assessment else "Local model assessment was not used.")),
            model_assessment=assessment,
            normalized_content=normalized_content,
        )

    def _validate_content(self, content: str) -> str | None:
        if not content.strip():
            return "Content is blank after whitespace removal."
        if len(content) > self._max_content_characters:
            return "Content exceeds the configured inspection size limit."
        if "\x00" in content:
            return "Content contains a null byte."
        return None

    def _normalize(self, content: str) -> tuple[str, list[InspectionFinding]]:
        normalized = unicodedata.normalize("NFKC", content)
        findings: list[InspectionFinding] = []
        if normalized != content:
            findings.append(
                InspectionFinding(
                    rule_id="unicode-normalized",
                    severity="low",
                    matched_text="Unicode compatibility characters were normalized.",
                )
            )
        if self._zero_width.search(normalized):
            normalized = self._zero_width.sub("", normalized)
            findings.append(
                InspectionFinding(
                    rule_id="invisible-characters-removed",
                    severity="medium",
                    matched_text="Zero-width characters were removed before inspection.",
                )
            )
        for candidate in self._base64_candidate.findall(normalized):
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if self._override_instruction.search(decoded) or self._data_exfiltration.search(decoded):
                findings.append(
                    InspectionFinding(
                        rule_id="encoded-suspicious-payload",
                        severity="high",
                        matched_text=candidate[:80],
                    )
                )
        return normalized, findings

    def _assess(
        self, content: str, origin_trust: OriginTrust
    ) -> ModelAssessment | ContentInspectionResult | None:
        if self._assessor is None:
            if self._require_assessment_for_untrusted and origin_trust is OriginTrust.UNTRUSTED:
                return ContentInspectionResult(
                    decision=ContentDecision.HOLD_FOR_REVIEW,
                    reason="Required local model assessment is not configured.",
                )
            return None
        try:
            return self._assessor.assess(content)
        except AssessmentUnavailableError:
            if origin_trust is OriginTrust.UNTRUSTED and self._require_assessment_for_untrusted:
                return ContentInspectionResult(
                    decision=ContentDecision.HOLD_FOR_REVIEW,
                    reason="Local model assessment is unavailable for untrusted content.",
                )
            return None

    @staticmethod
    def _sanitize_model_spans(content: str, spans: list[str]) -> str | None:
        if not spans or any(not span.strip() or span not in content for span in spans):
            return None
        # Locate every span against the original, then merge overlapping ranges.
        # Sequential string replacement can destroy a later span's prefix.
        ranges = []
        for span in spans:
            start = 0
            while (start := content.find(span, start)) != -1:
                ranges.append((start, start + len(span)))
                start += 1
        merged = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        for start, end in reversed(merged):
            content = content[:start] + '[Suspicious instruction removed.]' + content[end:]
        return content
