# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com

# ---------------------------------------------------------------------------
# Foreign Device Table (FDT) Management
#
# This module implements the Foreign Device Table used by BACnet/IP BBMD
# or BBMM-style controller logic.
#
# Design goals:
# - independent of transport and switch logic
# - monotonic-clock based expiration handling
# - predictable, minimal public API
# - safe to use from an OpenFlow-based controller application
# ---------------------------------------------------------------------------

from __future__ import annotations

# ---------------------------------------------------------------------------
# Standard library imports
# ---------------------------------------------------------------------------
import logging
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Type Aliases
# ---------------------------------------------------------------------------

# Address is represented as (IPv4 address string, UDP port).
Addr = Tuple[str, int]

# ---------------------------------------------------------------------------
# Data Model
# ---------------------------------------------------------------------------


@dataclass
class ForeignDeviceEntry:
    """
    One Foreign Device Table entry.

    Attributes
    ----------
    addr:
        Tuple of (IP address, UDP port).
    ttl_seconds:
        Configured TTL in seconds.
    expires_at:
        Monotonic-clock timestamp when the entry expires.
    last_seen:
        Monotonic-clock timestamp of the last refresh.
    """

    addr: Addr
    ttl_seconds: int
    expires_at: float
    last_seen: float

# ---------------------------------------------------------------------------
# Foreign Device Table
# ---------------------------------------------------------------------------


class ForeignDeviceTable:
    """
    In-memory Foreign Device Table with TTL-based expiration.
    """

    def __init__(
        self,
        *,
        clock: Optional[Callable[[], float]] = None,
        logger: Optional[logging.Logger] = None,
        ttl_cap_seconds: int = 3600,
    ) -> None:
        """
        Initialize the table.

        Parameters
        ----------
        clock:
            Clock function returning monotonic time. Defaults to time.monotonic.
        logger:
            Optional logger for debug and lifecycle messages.
        ttl_cap_seconds:
            Maximum TTL allowed for registrations.
        """
        self._clock = clock or time.monotonic
        self._logger = logger or logging.getLogger(__name__)
        self._ttl_cap_seconds = max(1, int(ttl_cap_seconds))
        self._entries: Dict[Addr, ForeignDeviceEntry] = {}

    # -----------------------------------------------------------------------
    # Internal Helpers
    # -----------------------------------------------------------------------
    def _now(self) -> float:
        """Return the current monotonic timestamp."""
        return float(self._clock())

    def _normalize_addr(self, addr: Addr) -> Addr:
        """Validate and normalize an address tuple."""
        if not isinstance(addr, tuple) or len(addr) != 2:
            raise ValueError("addr must be a tuple of (ip_address, udp_port)")
        ip_addr, udp_port = addr
        return str(ip_addr), int(udp_port)

    def _clamp_ttl(self, ttl_seconds: int) -> int:
        """Clamp TTL to the supported range."""
        ttl = int(ttl_seconds)
        if ttl < 1:
            ttl = 1
        if ttl > self._ttl_cap_seconds:
            ttl = self._ttl_cap_seconds
        return ttl

    # -----------------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------------
    def register(self, addr: Addr, ttl_seconds: int) -> None:
        """
        Create or replace a foreign device entry.
        """
        addr = self._normalize_addr(addr)
        now = self._now()
        ttl = self._clamp_ttl(ttl_seconds)

        self._entries[addr] = ForeignDeviceEntry(
            addr=addr,
            ttl_seconds=ttl,
            expires_at=now + ttl,
            last_seen=now,
        )

        self._logger.debug("Registered foreign device %s ttl=%s", addr, ttl)

    def touch(self, addr: Addr) -> None:
        """
        Refresh an existing entry's last-seen time and expiration.

        Unknown addresses are ignored.
        """
        addr = self._normalize_addr(addr)
        now = self._now()
        entry = self._entries.get(addr)
        if entry is None:
            return

        entry.last_seen = now
        entry.expires_at = now + entry.ttl_seconds

        self._logger.debug("Touched foreign device %s ttl=%s", addr, entry.ttl_seconds)

    def cleanup(self) -> int:
        """
        Remove expired entries.

        Returns
        -------
        int
            Number of removed entries.
        """
        now = self._now()
        expired = [addr for addr, entry in self._entries.items() if entry.expires_at <= now]

        for addr in expired:
            del self._entries[addr]

        if expired:
            self._logger.info("Removed %s expired foreign device(s)", len(expired))

        return len(expired)

    def list_addrs(self) -> List[Addr]:
        """
        Return the list of currently active foreign device addresses.
        """
        self.cleanup()
        return list(self._entries.keys())

    def entries(self) -> List[ForeignDeviceEntry]:
        """
        Return the list of active ForeignDeviceEntry objects.
        """
        self.cleanup()
        return list(self._entries.values())

    def snapshot(self) -> List[ForeignDeviceEntry]:
        """
        Return a snapshot of active entries.

        This is equivalent to entries() and exists for API convenience.
        """
        return self.entries()

    def get(self, addr: Addr) -> Optional[ForeignDeviceEntry]:
        """
        Return the active entry for an address, or None if absent/expired.
        """
        addr = self._normalize_addr(addr)
        self.cleanup()
        return self._entries.get(addr)

    def remaining_ttl(self, addr: Addr) -> int:
        """
        Return remaining TTL in seconds for an address.

        Returns 0 if the entry is missing or expired.
        """
        addr = self._normalize_addr(addr)
        self.cleanup()

        entry = self._entries.get(addr)
        if entry is None:
            return 0

        remaining = int(entry.expires_at - self._now())
        return max(0, remaining)

    def remove(self, addr: Addr) -> None:
        """
        Remove an entry if it exists.
        """
        addr = self._normalize_addr(addr)
        self._entries.pop(addr, None)

    # -----------------------------------------------------------------------
    # Python Special Methods
    # -----------------------------------------------------------------------
    def __len__(self) -> int:
        """Return the number of active entries."""
        self.cleanup()
        return len(self._entries)

    def __repr__(self) -> str:
        """Return a concise representation for debugging."""
        return (
            f"<ForeignDeviceTable entries={len(self._entries)} "
            f"ttl_cap_seconds={self._ttl_cap_seconds}>"
        )

# ---------------------------------------------------------------------------
# End of module
# ---------------------------------------------------------------------------
