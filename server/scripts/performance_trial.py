"""Automatic, same-path removal tests for optional performance tradeoffs.

The measurement owner supplies isolated trials, each with a fresh direct
control. No routes, process settings or active peers change during a trial.
Selections are scoped to this invocation and require a fresh comparison
after a change of network, release, profile or adjusted layer.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Callable, FrozenSet, Optional, Tuple


class Adjustment(Enum):
    # Deliberately limited to performance choices. Mandatory transport layers,
    # manual limits, protocol timing, security and loss guards are not switches.
    QUEUE_CONTROL = "queue-control"
    RELAXED_QUEUE = "relaxed-queue"
    PACING = "pacing"
    BATCH_WAIT = "batch-wait"


Settings = FrozenSet[Adjustment]


@dataclass(frozen=True)
class Sample:
    path: str  # owner's opaque identity for every invariant, including the network
    settings: Settings
    direct_mbps: float
    tunnel_mbps: float
    idle_ms: float
    loaded_ms: float
    idle_sent: int
    idle_verified: int
    loaded_sent: int
    loaded_verified: int
    packet_errors: int  # observed losses, drops, invalid or duplicate packets
    verified: bool  # includes transport, socket accounting and cleanup evidence
    upload_mbps: Optional[float] = None
    direct_upload_mbps: Optional[float] = None
    upload_loaded_ms: Optional[float] = None

    def passes(self) -> bool:
        if self.verified is not True or not isinstance(self.path, str) or not self.path.strip():
            return False
        counts = (self.idle_sent, self.idle_verified, self.loaded_sent,
                  self.loaded_verified, self.packet_errors)
        if any(type(v) is not int or v < 0 for v in counts):
            return False
        if (self.packet_errors or not self.idle_sent or not self.loaded_sent
                or self.idle_sent != self.idle_verified or self.loaded_sent != self.loaded_verified):
            return False

        def positive(v):
            return type(v) in (float, int) and 0 < v < math.inf and (type(v) is float or v.bit_length() < 1024)

        def qualifies(rate, control, delay):
            return (positive(rate) and positive(control) and positive(delay)
                    and rate > control * 0.93 and delay < 10)

        if not (positive(self.idle_ms) and self.idle_ms < 10
                and qualifies(self.tunnel_mbps, self.direct_mbps, self.loaded_ms)):
            return False
        up = (self.upload_mbps, self.direct_upload_mbps, self.upload_loaded_ms)
        return all(v is None for v in up) or qualifies(*up)

    def suspect_control(self) -> bool:
        # This owner measures the same incompressible payload over the same
        # physical path. A faster encrypted result may indicate a control dip.
        return (self.tunnel_mbps > self.direct_mbps or
                (self.upload_mbps is not None and self.upload_mbps > self.direct_upload_mbps))

    def preserves(self, base: Sample) -> bool:
        if (self.path != base.path or not self.passes() or not base.passes()
                or self.suspect_control() or base.suspect_control()
                or self.idle_sent != base.idle_sent or self.loaded_sent != base.loaded_sent
                or self.idle_ms > base.idle_ms or self.loaded_ms > base.loaded_ms
                or self.tunnel_mbps < base.tunnel_mbps
                or self.tunnel_mbps / self.direct_mbps < base.tunnel_mbps / base.direct_mbps):
            return False
        if self.upload_mbps is None or base.upload_mbps is None:
            return self.upload_mbps is None and base.upload_mbps is None
        return (self.upload_loaded_ms <= base.upload_loaded_ms and self.upload_mbps >= base.upload_mbps
                and self.upload_mbps / self.direct_upload_mbps >= base.upload_mbps / base.direct_upload_mbps)


@dataclass(frozen=True)
class Decision:
    selected: Settings
    measurements: Tuple[Sample, ...]
    removed: Tuple[Adjustment, ...]


def automatic_trial(path: str, configured: Settings, automatic: Settings,
                    measure: Callable[[Settings], Sample]) -> Decision:
    """Choose the settings for this measured path. Never test a manual opt-out.

    Every measurement must finish teardown before returning. A failing leg
    or changed owner invalidates the decision. Test one removal at a time,
    then reverse the order for apparent winners to catch transient advantages.
    The owner revalidates identity before using the returned selection.
    """
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Missing path identity")
    if not (isinstance(configured, frozenset) and isinstance(automatic, frozenset)
            and automatic <= configured and all(isinstance(k, Adjustment) for k in configured)):
        raise ValueError("Invalid performance controls")
    if Adjustment.RELAXED_QUEUE in configured and Adjustment.QUEUE_CONTROL not in configured:
        raise ValueError("Queue timing requires queue control")
    seen = []
    removed = []

    def read(expected):
        row = measure(expected)
        if (not isinstance(row, Sample) or row.path != path or row.settings != expected
                or not isinstance(row.settings, frozenset) or row.verified is not True):
            raise ValueError("Unverified measurement or changed path")
        seen.append(row)
        return row

    current = configured
    base = read(current)
    if automatic and base.passes() and base.suspect_control():
        base = read(current)
    original = base
    if not base.passes() or base.suspect_control():
        return Decision(current, tuple(seen), ())
    for adjustment in (Adjustment.RELAXED_QUEUE, Adjustment.PACING,
                       Adjustment.BATCH_WAIT, Adjustment.QUEUE_CONTROL):
        if adjustment not in automatic:
            continue
        if adjustment is Adjustment.QUEUE_CONTROL and Adjustment.RELAXED_QUEUE in current:
            continue
        trial = current - {adjustment}
        first = read(trial)
        if not first.preserves(base) or not first.preserves(original):
            continue
        repeat = read(trial)
        check = read(current)
        if not check.passes() or check.suspect_control():
            return Decision(configured, tuple(seen), ())
        if repeat.preserves(check) and repeat.preserves(base) and repeat.preserves(original):
            removed.append(adjustment)
            current, base = trial, repeat
        else:
            base = check
    return Decision(current, tuple(seen), tuple(removed))


class AutomaticSession:
    """Single-owner backend for one verified path and configuration.

    Call observe with the owner's existing speed and packet measurements.
    The caller serializes the operation with other changes to the endpoint.
    switch must compare path and current settings before an atomic change,
    verify readback, and raise on failure. It may only target this owner.
    """

    def __init__(self, path: str, configured: Settings, automatic: Settings):
        self.path = path
        self.configured = configured
        self.automatic = automatic
        self.selected = configured
        self.reference: Optional[Sample] = None

    def observe(self, current: Sample, measure: Callable[[Settings], Sample],
                switch: Callable[[str, Settings, Settings], None]) -> Decision:
        if not isinstance(current, Sample) or current.path != self.path or current.settings != self.selected:
            raise ValueError("Observation does not match the current owner")
        if self.reference is not None:
            if not current.preserves(self.reference):
                switch(self.path, self.selected, self.configured)
                self.selected = self.configured
                self.reference = None
            inactive = self.configured - self.selected
            return Decision(self.selected, (current,), tuple(k for k in Adjustment if k in inactive))

        initial = True

        def observe_or_probe(expected):
            nonlocal initial
            if initial:
                initial = False
                return current
            return measure(expected)

        decision = automatic_trial(self.path, self.configured, self.automatic, observe_or_probe)
        if decision.selected != self.configured:
            switch(self.path, self.selected, decision.selected)
            self.selected = decision.selected
            self.reference = current
        return decision
