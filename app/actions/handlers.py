"""Zeek GPS actions: auth and pull_observations."""

import asyncio
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List

import httpx
from gundi_core.events import LogLevel

from app.actions.configurations import (
    AuthenticateConfig,
    PullObservationsConfig,
    ReloadHistoryConfig,
    get_auth_config,
)
from app.actions.core import action_title
from app.actions.zeekgps_client import (
    ZeekAuthError,
    ZeekError,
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
HISTORY_CONCURRENCY = 2
# Pause after each history request. Zeek answered a burst of 125 requests within
# a second with empty replies, while the same requests spaced out returned points.
HISTORY_REQUEST_PAUSE = 1.0
# Vehicles whose history hasn't started by then are left for a later run, which
# keeps a first run well inside the runner's 9-minute limit per action.
HISTORY_TIME_BUDGET = timedelta(minutes=5)
# A history send still going at this point stops between batches.
HISTORY_SEND_LIMIT = timedelta(minutes=7)
# No history send runs past this point (all three limits count from the start of
# the action), leaving time to save progress and send the latest positions.
HISTORY_HARD_STOP = timedelta(minutes=8)
MISSING_VEHICLES_STATE = "missing-vehicles"
HISTORY_PROGRESS_STATE = "history-progress"
# Written by Reload History. A pull checks it before every save, so a pull that
# was already running when the state was cleared can't write its old state back.
RESET_STATE = "reset"
# After this many failed tries a vehicle's history is given up on.
HISTORY_MAX_TRIES = 3
# Marks a vehicle whose history was given up on: older than any real position,
# so the regular path sends its latest position.
GIVEN_UP = "1970-01-01T00:00:00+00:00"
_clock = time.monotonic


@action_title("Authentication")
async def action_auth(integration, action_config: AuthenticateConfig):
    """Check the Zeek GPS sign-in and count the account's vehicles."""
    try:
        session = await authenticate(
            username=action_config.username,
            password=action_config.password.get_secret_value(),
            license_key=action_config.license_key.get_secret_value(),
        )
    except ZeekError as e:  # Includes ZeekAuthError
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


def _plural(count: int, word: str) -> str:
    return f"{count:,} {word}" if count == 1 else f"{count:,} {word}s"


def _names(unit_ids: List[str], vehicles: Dict[str, ZeekVehicle], limit: int = 10) -> str:
    names = [vehicles[u].name if u in vehicles else u for u in unit_ids]
    shown = ", ".join(names[:limit])
    return shown if len(names) <= limit else f"{shown} and {len(names) - limit} more"


@dataclass
class HistoryResult:
    sent: int = 0
    loaded: List[str] = field(default_factory=list)
    out_of_time: List[str] = field(default_factory=list)
    partly_sent: List[str] = field(default_factory=list)
    failed: Dict[str, str] = field(default_factory=dict)
    given_up: Dict[str, str] = field(default_factory=dict)
    unreadable: int = 0


async def _reset_id(integration_id: str) -> str:
    return (await state_manager.get_state(integration_id, PULL_OBSERVATIONS, RESET_STATE)).get("id", "")


async def _save(integration_id: str, state: dict, source_id: str, reset_id: str) -> bool:
    """Save pull state unless Reload History ran since this pull started."""
    if await _reset_id(integration_id) != reset_id:
        logger.info("Not saving %s for integration %s: Reload History ran during this pull", source_id, integration_id)
        return False
    await state_manager.set_state(integration_id, PULL_OBSERVATIONS, state, source_id)
    return True


def _state_key(integration_id: str, source_id: str) -> str:
    # Same key format as IntegrationStateManager uses (app/services/state.py).
    return f"integration_state.{integration_id}.{PULL_OBSERVATIONS}.{source_id}"


async def _reset_state(integration_id: str) -> None:
    """Write a new reset marker and clear the pull's state in one Redis transaction.

    Done as one step so no pull can read the new marker together with the old
    state: a pull reads the marker before the state, so it either sees both
    before the reset (and its saves are then refused) or both after it.
    """
    async with state_manager.db_client.pipeline(transaction=True) as pipe:
        pipe.set(_state_key(integration_id, RESET_STATE), json.dumps({"id": uuid.uuid4().hex}))
        pipe.delete(*(_state_key(integration_id, s) for s in ("no-source", HISTORY_PROGRESS_STATE, MISSING_VEHICLES_STATE)))
        await pipe.execute()


async def _load_history(
    integration_id: str,
    session: ZeekSession,
    license_key: str,
    latest: List[ZeekPosition],
    vehicles: Dict[str, ZeekVehicle],
    subject_type: str,
    days_to_load: int,
    last_sent: Dict[str, str],
    run_started: float,
    reset_id: str = "",
) -> HistoryResult:
    """Send the recent track of vehicles seen for the first time.

    A vehicle with no points in that window still gets its latest position sent,
    so it shows up on the map. Progress is saved after every batch, so a run that
    stops partway carries on from the last position sent instead of starting over.
    Vehicles not started within HISTORY_TIME_BUDGET stay unmarked for a later run.
    A vehicle whose history fails HISTORY_MAX_TRIES times is given up on: only its
    latest position is sent, through the regular path.
    """
    end = datetime.now(timezone.utc)
    window_start = end - timedelta(days=days_to_load)
    deadline = run_started + HISTORY_TIME_BUDGET.total_seconds()
    send_limit = run_started + HISTORY_SEND_LIMIT.total_seconds()
    hard_stop = run_started + HISTORY_HARD_STOP.total_seconds()
    semaphore = asyncio.Semaphore(HISTORY_CONCURRENCY)
    result = HistoryResult()
    progress = await state_manager.get_state(integration_id, PULL_OBSERVATIONS, HISTORY_PROGRESS_STATE)
    # Writes to the shared state keys go one at a time, each taking its snapshot
    # inside the lock, so an older snapshot can't land after a newer one.
    write_lock = asyncio.Lock()

    async def save_progress() -> None:
        async with write_lock:
            await _save(integration_id, progress, HISTORY_PROGRESS_STATE, reset_id)

    async def save_last_sent() -> None:
        async with write_lock:
            await _save(integration_id, last_sent, "no-source", reset_id)

    async def fail(unit_id: str, reason: str) -> None:
        tries = progress.setdefault(unit_id, {}).get("failures", 0) + 1
        if tries >= HISTORY_MAX_TRIES:
            # Hand the vehicle to the regular path, which sends its latest position.
            progress.pop(unit_id, None)
            last_sent[unit_id] = GIVEN_UP
            await save_last_sent()
            result.given_up[unit_id] = reason
        else:
            progress[unit_id]["failures"] = tries
            result.failed[unit_id] = reason
        await save_progress()

    async def load(position: ZeekPosition) -> None:
        unit_id = position.unit_id
        async with semaphore:
            if _clock() > deadline:
                result.out_of_time.append(unit_id)
                return
            sent_until = progress.get(unit_id, {}).get("sent_until")
            sent_until = datetime.fromisoformat(sent_until) if sent_until else None
            try:
                track = await get_history(
                    token=session.token,
                    license_key=license_key,
                    client_id=session.client_id,
                    unit_id=unit_id,
                    start=max(window_start, sent_until) if sent_until else window_start,
                    end=end,
                )
            except (ZeekError, httpx.HTTPError) as e:
                logger.warning("Zeek GPS didn't send the history for unit %s: %r", unit_id, e)
                await fail(unit_id, str(e) or type(e).__name__)
                return
            finally:
                await asyncio.sleep(HISTORY_REQUEST_PAUSE)
            result.unreadable += track.unreadable
            if not track and position.recorded_at >= window_start and (
                not sent_until or position.recorded_at > sent_until
            ):
                # The vehicle reported inside the window (and, when resuming, after the
                # last position sent), so its history can't be empty: Zeek sent an empty
                # reply instead of the points.
                logger.warning("Zeek GPS returned empty history for unit %s, which reported at %s", unit_id, position.recorded_at)
                await fail(
                    unit_id,
                    f"Zeek GPS returned no history although the vehicle reported at "
                    f"{position.recorded_at:%Y-%m-%d %H:%M} UTC",
                )
                return
            if not track or track[-1].recorded_at < position.recorded_at:
                track.append(position)
            if sent_until:
                track = [p for p in track if p.recorded_at > sent_until]
            vehicle = vehicles.get(unit_id) or ZeekVehicle(unit_id, unit_id)
            vehicle_sent = 0
            for batch in generate_batches(track, OBSERVATION_BATCH_SIZE):
                batch = list(batch)
                now = _clock()
                if now > send_limit:
                    (result.partly_sent if vehicle_sent else result.out_of_time).append(unit_id)
                    return
                try:
                    await asyncio.wait_for(
                        send_observations_to_gundi(
                            observations=[position_to_observation(p, vehicle, subject_type) for p in batch],
                            integration_id=integration_id,
                        ),
                        timeout=max(hard_stop - now, 0),
                    )
                except asyncio.TimeoutError:
                    # Out of time, not a failure: the saved progress lets a later run carry on.
                    (result.partly_sent if vehicle_sent else result.out_of_time).append(unit_id)
                    return
                except Exception as e:  # Keep the other vehicles going.
                    logger.exception("Sending history for unit %s to Gundi failed", unit_id)
                    await fail(unit_id, f"Gundi didn't accept its positions ({str(e) or type(e).__name__})")
                    return
                vehicle_sent += len(batch)
                result.sent += len(batch)
                # Saved after every batch, so a run that stops here carries on from this point.
                progress.setdefault(unit_id, {})["sent_until"] = batch[-1].recorded_at.isoformat()
                await save_progress()
            last_sent[unit_id] = (track[-1].recorded_at if track else sent_until).isoformat()
            await save_last_sent()
            if progress.pop(unit_id, None) is not None:
                await save_progress()
            result.loaded.append(unit_id)

    await asyncio.gather(*(load(p) for p in latest))
    return result


async def _log(integration_id: str, title: str, level: LogLevel, data: dict = None) -> None:
    logger.log(logging.WARNING if level == LogLevel.WARNING else logging.INFO, title)
    await log_action_activity(
        integration_id=integration_id,
        action_id=PULL_OBSERVATIONS,
        title=title,
        level=level,
        data=data,
    )


async def _log_history(integration_id: str, result: HistoryResult, days: int, vehicles: Dict[str, ZeekVehicle]) -> None:
    if result.loaded:
        await _log(
            integration_id,
            f"Loaded the last {_plural(days, 'day')} of positions for {_plural(len(result.loaded), 'vehicle')} "
            f"seen for the first time, {_plural(result.sent, 'position')} in all.",
            LogLevel.INFO,
            {"vehicles": _names(result.loaded, vehicles), "positions_sent": result.sent},
        )
    if result.out_of_time:
        minutes = int(HISTORY_TIME_BUDGET.total_seconds() // 60)
        await _log(
            integration_id,
            f"History for {_plural(len(result.out_of_time), 'vehicle')} wasn't loaded in this run because "
            f"loading history took more than {minutes} minutes.",
            LogLevel.WARNING,
            {"vehicles": _names(result.out_of_time, vehicles)},
        )
    if result.partly_sent:
        minutes = int(HISTORY_SEND_LIMIT.total_seconds() // 60)
        await _log(
            integration_id,
            f"Only part of the history for {_plural(len(result.partly_sent), 'vehicle')} was sent in this run "
            f"because sending history took more than {minutes} minutes.",
            LogLevel.WARNING,
            {"vehicles": _names(result.partly_sent, vehicles)},
        )
    if result.failed:
        reasons = sorted(set(result.failed.values()))
        await _log(
            integration_id,
            f"History for {_plural(len(result.failed), 'vehicle')} "
            f"({_names(list(result.failed), vehicles)}) wasn't loaded because: {'; '.join(reasons[:3])}",
            LogLevel.WARNING,
            {"vehicles": _names(list(result.failed), vehicles)},
        )
    if result.given_up:
        reasons = sorted(set(result.given_up.values()))
        await _log(
            integration_id,
            f"History for {_plural(len(result.given_up), 'vehicle')} ({_names(list(result.given_up), vehicles)}) "
            f"wasn't loaded after {HISTORY_MAX_TRIES} tries, so only new positions are sent for them. "
            f"Last reason: {'; '.join(reasons[:3])}",
            LogLevel.WARNING,
            {"vehicles": _names(list(result.given_up), vehicles)},
        )
    if result.unreadable:
        await _log(
            integration_id,
            f"Zeek GPS sent {_plural(result.unreadable, 'history position')} with a missing or malformed "
            "time, location or vehicle, so they weren't sent.",
            LogLevel.WARNING,
        )


# Every 10 minutes: one sign-in plus one positions call per run is about
# 9,000 requests a month, well inside the 18,500 a Zeek license allows. A
# vehicle seen for the first time costs one more call, for its history.
@action_title("Fetch Vehicle Positions from Zeek GPS")
@crontab_schedule("*/10 * * * *")
@activity_logger()
async def action_pull_observations(integration, action_config: PullObservationsConfig):
    """Send the latest position of every vehicle on the Zeek GPS account to Gundi."""
    run_started = _clock()
    integration_id = str(integration.id)
    auth_config = get_auth_config(integration)
    license_key = auth_config.license_key.get_secret_value()

    session = await authenticate(
        username=auth_config.username,
        password=auth_config.password.get_secret_value(),
        license_key=license_key,
    )
    vehicles = {v.unit_id: v for v in session.vehicles}
    if not vehicles:
        await _log(
            integration_id,
            f"No positions were fetched because the Zeek GPS account {session.client_name} has no vehicles.",
            LogLevel.WARNING,
        )
        return {"vehicles": 0, "positions_received": 0, "observations_sent": 0}

    positions = await get_latest_positions(
        token=session.token,
        license_key=license_key,
        client_id=session.client_id,
        unit_ids=list(vehicles),
    )

    reset_id = await _reset_id(integration_id)
    last_sent = await state_manager.get_state(integration_id, PULL_OBSERVATIONS)
    subject_type = action_config.subject_type.strip()
    first_seen = [p for p in positions if p.unit_id not in last_sent]

    history = HistoryResult()
    if first_seen:
        history = await _load_history(
            integration_id, session, license_key, first_seen, vehicles,
            subject_type, action_config.days_to_load, last_sent, run_started, reset_id,
        )
        await _log_history(integration_id, history, action_config.days_to_load, vehicles)

    first_seen_units = {p.unit_id for p in first_seen}
    fresh = _new_positions(
        [p for p in positions if p.unit_id in last_sent and (p.unit_id not in first_seen_units or p.unit_id in history.given_up)],
        last_sent,
    )

    sent = 0
    for batch in generate_batches(fresh, OBSERVATION_BATCH_SIZE):
        batch = list(batch)
        await send_observations_to_gundi(
            observations=[
                position_to_observation(p, vehicles.get(p.unit_id) or ZeekVehicle(p.unit_id, p.unit_id), subject_type)
                for p in batch
            ],
            integration_id=integration_id,
        )
        sent += len(batch)
        # Saved after every accepted batch, so a later batch failing doesn't
        # make the next run send this one again.
        for position in batch:
            last_sent[position.unit_id] = position.recorded_at.isoformat()
        await _save(integration_id, last_sent, "no-source", reset_id)

    if positions.unreadable:
        await _log(
            integration_id,
            f"Zeek GPS sent {_plural(positions.unreadable, 'latest position')} with a missing or malformed "
            "time, location or vehicle, so they weren't sent.",
            LogLevel.WARNING,
        )

    if not positions and not positions.unreadable:
        # Zeek answers some problems (an expired token, possibly a used-up request
        # limit) with an empty reply instead of an error.
        await _log(
            integration_id,
            f"No positions were sent because Zeek GPS returned none for any of the "
            f"{_plural(len(vehicles), 'vehicle')} on the account.",
            LogLevel.WARNING,
        )

    # Logged only when the list changes, not on every 10-minute run.
    reported = {p.unit_id for p in positions}
    missing = sorted(u for u in vehicles if u not in reported)
    previous_missing = (await state_manager.get_state(integration_id, PULL_OBSERVATIONS, MISSING_VEHICLES_STATE)).get("units", [])
    if missing != previous_missing:
        if missing:
            await _log(
                integration_id,
                f"Zeek GPS didn't send a position for {_plural(len(missing), 'vehicle')} "
                f"({_names(missing, vehicles)}) because "
                f"{'it hasn' if len(missing) == 1 else 'they haven'}'t reported a valid location yet.",
                LogLevel.INFO,
            )
        await _save(integration_id, {"units": missing}, MISSING_VEHICLES_STATE, reset_id)

    logger.info(
        "Zeek GPS pull for integration %s: %d vehicles, %d latest positions, %d observations sent",
        integration_id, len(vehicles), len(positions), sent + history.sent,
    )
    return {
        "vehicles": len(vehicles),
        "positions_received": len(positions),
        "observations_sent": sent + history.sent,
    }


@action_title("Reload History")
@activity_logger()
async def action_reload_history(integration, action_config: ReloadHistoryConfig):
    """Forget which positions were sent, so the next pull loads each vehicle's history again."""
    integration_id = str(integration.id)
    if not action_config.confirm:
        return {"reloaded": False, "message": "Nothing was cleared because Load History Again wasn't ticked."}
    await _reset_state(integration_id)
    await log_action_activity(
        integration_id=integration_id,
        action_id="reload_history",
        title="Cleared the saved positions for every vehicle, so the next Fetch Vehicle Positions run loads their history again.",
        level=LogLevel.INFO,
    )
    return {"reloaded": True}
