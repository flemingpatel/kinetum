"""Define bounds shared by validation and benchmark inputs."""

from __future__ import annotations

from typing import Tuple


# Packet tag identities are independent of the configuration epoch.
INITIAL_GENERATION_TAG = 1
NEXT_GENERATION_TAG = 2


class CONSTANTS:
    """Fixed physical-validation bounds and shared defaults."""

    # Supplied Ethernet frame bytes, excluding FCS; 1514 fits a 1500-byte IP MTU.
    PACKET_SIZES: Tuple[int, ...] = (64, 128, 256, 512, 1024, 1514)
    MINIMUM_FRAME_FLOWS: int = 64

    # Process management
    PROCESS_READY_TIMEOUT_S: int = 30
    # Photon owns two child termination graces and its final logging drain.
    PROCESS_SHUTDOWN_TIMEOUT_S: int = 30

    # Local control sockets for the kit's Photon pair.
    DP_ENDPOINT: str = "unix:/run/kinetum_validation/dp/service.sock"
    CP_ENDPOINT: str = "unix:/run/kinetum_validation/cp/operator.sock"

    # Test thresholds
    MAX_ACCEPTABLE_LOSS_PCT: float = 1.0
    RSS_MIN_NUM_FLOWS: int = 64
    MAX_PACKET_RATE_PPS: int = 1_000_000_000

    # External forwarding-loss bound. Source/capture integrity and exact
    # transition evidence remain mandatory regardless of this tolerance.
    EPOCH_LOSS_TOLERANCE_PCT: float = 0.1

    # Owner-publication intervals qualify load; collection time only fences freshness.
    EPOCH_LOAD_INTERVAL_MIN_NS: int = 1_000_000_000
    EPOCH_LOAD_INTERVAL_MAX_NS: int = 3_000_000_000
    EPOCH_LOAD_REQUIRED_INTERVALS: int = 3
    EPOCH_LOAD_RATE_TOLERANCE: float = 0.01
    EPOCH_LOAD_RESOLUTION_LIMIT: float = 0.005
    EPOCH_TAIL_S: float = 1.0
    EPOCH_LOAD_MIN_PHASE_S: float = EPOCH_LOAD_REQUIRED_INTERVALS * EPOCH_LOAD_INTERVAL_MIN_NS / 1_000_000_000
