"""Zeek GPS actions: auth and pull_observations."""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, List

import httpx
from gundi_core.events import LogLevel

from app.actions.configurations import (
    AuthenticateConfig,
    PullObservationsConfig,
    get_auth_config,
)
from app.actions.core import action_title
from app.actions.zeekgps_client import (
    ZeekAuthError,
    ZeekPosition,
    ZeekVehicle,
    ZeekSession,
    authenticate,
    get_history,
    get_latest_positions,
)
from app.services.action_scheduler import crontab_schedule
from app.services.activity_logger import activity_logger, log_action_activity
from app.services.gundi import send_observations_to_gundi
from app.services.state import IntegrationStateManager
from app.services.utils import generate_batches

logger = logging.getLogger(__name__)

state_manager = IntegrationStateManager()

OBSERVATION_BATCH_SIZE = 200
PULL_OBSERVATIONS = "pull_observations"
# How many vehicles get their history loaded at the same time on a first run.
HISTORY_CONCURRENCY = 5


@action_title("Authentication")
async def action_auth(integration, action_config: AuthenticateConfig):
    """Check the Zeek GPS sign-in and count the account's vehicles."""
    try:
        session = await authenticate(
            username=action_config.username,
            password=action_config.password.get_secret_value(),
            license_key=action_config.license_key.get_secret_value(),
        )
    except ZeekAuthError as e:
        return {"valid_credentials": False, "message": str(e)}
    except httpx.HTTPError as e:
        return {"valid_credentials": False, "message": f"Couldn't reach Zeek GPS: {e}"}
    return {
        "valid_credentials": True,
        "account": session.client_name,
        "vehicles_count": len(session.vehicles),
    }


def position_to_observation(
    position: ZeekPosition, vehicle: ZeekVehicle, subject_type: str
) -> dict:
    additional = {
        "speed_kmph": position.speed,
        "heading": position.heading,
        "ignition": position.ignition,
        "odometer": position.odometer,
        "event_code": position.event_code,
    }
    return {
        "source": position.unit_id,
        "source_name": vehicle.name,
        "type": "tracking-device",
        "subject_type": subject_type,
        "recorded_at": position.recorded_at.isoformat(),
        "location": {"lat": position.latitude, "lon": position.longitude},
        "additional": {k: v for k, v in additional.items() if v not in (None, "")},
    }


def _new_positions(positions: List[ZeekPosition], last_sent: Dict[str, str]) -> List[ZeekPosition]:
    """Keep only positions newer than the last one sent for that unit.

    UltimasUbicaciones repeats a unit's last position until it reports again,
    so units that stay quiet would otherwise be sent over and over.
    """
    fresh = []
    for position in positions:
        previous = last_sent.get(position.unit_id)
        if previous and position.recorded_at <= datetime.fromisoformat(previous):
            continue
        fresh.append(position)
    return fresh


async def _send(observations: List[dict], integration_id: str) -> int:
    sent = 0
    for batch in generate_batches(observations, OBSERVATION_BATCH_SIZE):
        await send_observations_to_gundi(observations=list(batch), integration_id=integration_id)
        sent += len(batch)
    return sent


async def _load_history(
    integration_id: str,
    session: ZeekSession,
    license_key: str,
    latest: List[ZeekPosition],
    vehicles: Dict[str, ZeekVehicle],
    subject_type: str,
    days_to_load: int,
    last_sent: Dict[str, str],
) -> int:
    """Send the recent track of vehicles seen for the first time.

    A vehicle with no points in that window still gets its latest position sent,
    so it shows up on the map.
    """
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days_to_load)
    semaphore = asyncio.Semaphore(HISTORY_CONCURRENCY)

    async def load(position: ZeekPosition) -> int:
        async with semaphore:
            track = await get_history(
                token=session.token,
                license_key=license_key,
                client_id=session.client_id,
                unit_id=position.unit_id,
                start=start,
                end=end,
            )
            if not track or track[-1].recorded_at < position.recorded_at:
                track.append(position)
            vehicle = vehicles.get(position.unit_id) or ZeekVehicle(position.unit_id, position.unit_id)
            sent = await _send([position_to_observation(p, vehicle, subject_type) for p in track], integration_id)
            # Saved per vehicle, so a run that stops halfway doesn't load the same history twice.
            last_sent[position.unit_id] = track[-1].recorded_at.isoformat()
            await state_manager.set_state(integration_id, PULL_OBSERVATIONS, last_sent)
            return sent

    return sum(await asyncio.gather(*(load(p) for p in latest)))


# Every 10 minutes: one sign-in plus one positions call per run is about
# 9,000 requests a month, well inside the 18,500 a Zeek license allows. A
# vehicle seen for the first time costs one more call, for its history.
@action_title("Fetch Vehicle Positions from Zeek GPS")
@crontab_schedule("*/10 * * * *")
@activity_logger()
async def action_pull_observations(integration, action_config: PullObservationsConfig):
    """Send the latest position of every vehicle on the Zeek GPS account to Gundi."""
    integration_id = str(integration.id)
    auth_config = get_auth_config(integration)
    license_key = auth_config.license_key.get_secret_value()

    session = await authenticate(
        username=auth_config.username,
        password=auth_config.password.get_secret_value(),
        license_key=license_key,
    )
    vehicles = {v.unit_id: v for v in session.vehicles}
    positions = await get_latest_positions(
        token=session.token,
        license_key=license_key,
        client_id=session.client_id,
        unit_ids=list(vehicles),
    )

    last_sent = await state_manager.get_state(integration_id, PULL_OBSERVATIONS)
    subject_type = action_config.subject_type.strip()
    first_seen = [p for p in positions if p.unit_id not in last_sent]
    fresh = _new_positions([p for p in positions if p.unit_id in last_sent], last_sent)

    history_sent = 0
    if first_seen:
        history_sent = await _load_history(
            integration_id, session, license_key, first_seen, vehicles,
            subject_type, action_config.days_to_load, last_sent,
        )
        await log_action_activity(
            integration_id=integration_id,
            action_id=PULL_OBSERVATIONS,
            title=(
                f"Loaded the last {action_config.days_to_load} days of positions for "
                f"{len(first_seen)} vehicles seen for the first time ({history_sent} positions)."
            ),
            level=LogLevel.INFO,
        )

    observations = [
        position_to_observation(p, vehicles.get(p.unit_id) or ZeekVehicle(p.unit_id, p.unit_id), subject_type)
        for p in fresh
    ]
    sent = await _send(observations, integration_id)
    if fresh:
        for position in fresh:
            last_sent[position.unit_id] = position.recorded_at.isoformat()
        await state_manager.set_state(integration_id, PULL_OBSERVATIONS, last_sent)

    if len(positions) < len(vehicles):
        await log_action_activity(
            integration_id=integration_id,
            action_id=PULL_OBSERVATIONS,
            title=(
                f"Zeek GPS didn't send a position for {len(vehicles) - len(positions)} of "
                f"{len(vehicles)} vehicles because they haven't reported a valid location yet."
            ),
            level=LogLevel.INFO,
        )

    return {
        "vehicles": len(vehicles),
        "positions_received": len(positions),
        "observations_sent": sent + history_sent,
    }
