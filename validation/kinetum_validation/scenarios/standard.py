"""Measure forwarding for one fixed packet size."""

from __future__ import annotations

import asyncio
import time

from ..results import TestResult
from .context import ScenarioContext, POST_SEND_DRAIN_S
from ..statistics import format_number
from ..process.system_tools import RECOVERABLE_EXCEPTIONS


async def run_packet_test(context: ScenarioContext, packet_size: int) -> TestResult:
    """Run packet forwarding test for a specific size."""
    context.reporter.print_step(f"PACKET TEST ({packet_size}B)")

    start_time = time.monotonic()
    pcap_file = context.config.output_dir / f"capture_{packet_size}.pcap"

    try:
        # Start capture
        # NAT changes source address and port in the canonical gateway scenario.
        capture_filter = f"udp dst port {context.config.packet.base_dport}"
        await context.require_traffic().start_capture(pcap_file, capture_filter)

        # Generate packets
        stats = await context.generate_packets(packet_size)

        # Keep capture open for the bounded post-send dataplane drain.
        await asyncio.sleep(POST_SEND_DRAIN_S)

        analysis = await context.complete_capture(
            pcap_file=pcap_file,
            sender=stats,
        )

        # Calculate results
        loss_pct = analysis.loss_pct(stats.tx_count)
        average_latency = context.measured_average_latency(analysis)
        clean_traffic = context.traffic_observation_is_clean(stats, analysis)
        passed = clean_traffic and loss_pct <= context.config.max_loss_pct

        result = TestResult(
            packet_size=packet_size,
            passed=passed,
            tx_count=stats.tx_count,
            rx_count=analysis.valid,
            loss_pct=loss_pct,
            avg_latency_us=average_latency,
            throughput_pps=stats.actual_pps,
            duration_s=time.monotonic() - start_time,
            message=(
                f"Loss: {format_number(loss_pct, 2)}%"
                if clean_traffic
                else "Traffic observations do not satisfy the scenario requirements"
            ),
        )

        return result

    except RECOVERABLE_EXCEPTIONS as e:
        await context.stop_capture_if_running()
        return TestResult(
            packet_size=packet_size,
            passed=False,
            duration_s=time.monotonic() - start_time,
            message=str(e),
        )
