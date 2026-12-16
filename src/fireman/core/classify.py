"""Classify each rule of a policy the way FIREMAN does."""

from __future__ import annotations

import structlog

from fireman import model as m
from fireman.core.base import PolicyBase
from fireman.model.types import ActionT

logger = structlog.get_logger()


class ClassifyMixin(PolicyBase):
    """Adds FIREMAN classification to :class:`~fireman.core.compiled.CompiledPolicy`."""

    def classify(self) -> tuple[m.Finding, ...]:
        """Find every anomaly in the policy, in rule order.

        The default action is never classified and never shows up in ``related``.

        Returns:
            The findings, several per rule at most; a clean policy gives none.
        """
        logger.info("classify start", rules=len(self._explicit))
        findings = tuple(finding for index in range(len(self._explicit)) for finding in self._findings(index))
        logger.info(
            "classify end",
            rules=len(self._explicit),
            findings=len(findings),
            **{kind.value: sum(f.anomaly == kind for f in findings) for kind in m.Anomaly},
        )
        return findings

    def _findings(self, index: int) -> list[m.Finding]:
        """Findings for the rule at ``index``."""
        state = self.states[index]
        action, traffic = state.rule.action, state.rule.traffic
        if traffic.is_empty or (self.universe is not None and (traffic & self.universe).is_empty):
            return [self._finding(index, m.Anomaly.EMPTY, ())]
        other = self._overlapping(index, "deny" if action == "accept" else "accept")

        if state.effective.is_empty:
            if other:
                return [self._finding(index, m.Anomaly.SHADOWED, other)]
            return [self._finding(index, m.Anomaly.REDUNDANT, self._overlapping(index, action))]

        findings: list[m.Finding] = []
        general = tuple(i for i in other if (self.states[i].rule.traffic - traffic).is_empty)
        if general:
            findings.append(self._finding(index, m.Anomaly.GENERALIZATION, general))
        if other:
            findings.append(self._finding(index, m.Anomaly.CORRELATED, other))
        if later := self._decided_later(index):
            findings.append(self._finding(index, m.Anomaly.REDUNDANT, later))
        return findings

    def _overlapping(self, index: int, action: ActionT) -> tuple[int, ...]:
        """Earlier rules with ``action`` whose ``effective`` set overlaps the rule at ``index``.

        The earlier states already hold the union of those sets, so the scan only runs on a hit.
        """
        traffic = self.states[index].rule.traffic
        if index == 0:
            return ()
        before = self.states[index - 1]
        if (traffic & (before.accept if action == "accept" else before.deny)).is_empty:
            return ()
        return tuple(
            i
            for i, s in enumerate(self.states[:index])
            if s.rule.action == action and not (traffic & s.effective).is_empty
        )

    def _finding(self, index: int, anomaly: m.Anomaly, related: tuple[int, ...]) -> m.Finding:
        """A finding with state positions turned into rule ids."""
        return m.Finding(rule=self._id(index), anomaly=anomaly, related=tuple(self._id(i) for i in related))

    def _decided_later(self, index: int) -> tuple[int, ...]:
        """Later explicit rules that would give this rule's traffic the same action, or ``()`` if not.

        Without the rule its traffic falls through, so it is run through the later rules' own traffic
        (their ``effective`` sets never saw it) with first match winning.
        """
        state = self.states[index]
        rest = state.effective
        out: list[int] = []
        for later_index in range(index + 1, len(self._explicit)):
            later = self.states[later_index].rule
            hit = rest & later.traffic
            if hit.is_empty:
                continue
            if later.action != state.rule.action:
                return ()
            out.append(later_index)
            rest -= hit
            if rest.is_empty:
                return tuple(out)
        return ()
