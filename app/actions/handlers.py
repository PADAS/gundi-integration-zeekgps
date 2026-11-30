"""Zeek GPS actions: auth and pull_observations."""

import logging
from datetime import datetime
from typing import Dict, List

import httpx
from gundi_core.events import LogLevel

from app.actions.configurations import (
    AuthenticateConfig,
    PullObservationsConfig,
    get_auth_config,
)
from app.actions.core import action_description, action_title
from app.actions.zeekgps_client import (
    ZeekAuthError,
    ZeekPosition,
    ZeekVehicle,
    authenticate,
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


@action_title("Authentication")
@action_description(
    "Signs in to Zeek GPS with the username, password and license key, "
    "and shows the account name and how many vehicles it has."
)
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


# Every 10 minutes: one sign-in plus one positions call per run is about
# 9,000 requests a month, well inside the 18,500 a Zeek license allows.
@action_title("Fetch Vehicle Positions from Zeek GPS")
@action_description(
    "Every 10 minutes, fetches the latest position of every vehicle on the Zeek GPS account "
    "and sends the new ones to Gundi, with speed, heading, ignition, odometer and event code."
)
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
    fresh = _new_positions(positions, last_sent)
    subject_type = action_config.subject_type.strip()
    observations = [
        position_to_observation(p, vehicles.get(p.unit_id) or ZeekVehicle(p.unit_id, p.unit_id), subject_type)
        for p in fresh
    ]

    sent = 0
    for batch in generate_batches(observations, OBSERVATION_BATCH_SIZE):
        await send_observations_to_gundi(observations=list(batch), integration_id=integration_id)
        sent += len(batch)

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
        "observations_sent": sent,
    }
