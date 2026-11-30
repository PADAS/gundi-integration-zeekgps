"""Client for the Zeek GPS API (Argus Tecnologías), a .NET ASMX web service.

The service also accepts plain HTTP POST with form fields and answers with
XML, which is what this client uses. It has no dependency on Gundi code.
"""

import io
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import httpx

DEFAULT_BASE_URL = "https://apps.zeekgps.com/cmovilapi3ws/cmovilapi3ws.asmx"
DEFAULT_TIMEOUT = 60.0

# AutentificaUsuario returns Estatus 1 together with a token on success.
AUTH_STATUS_OK = "1"


class ZeekError(Exception):
    """Zeek GPS answered with something this client can't use."""


class ZeekAuthError(ZeekError):
    """Zeek GPS refused the username, password or license key."""

    def __init__(self, message: str, status: Optional[str] = None):
        super().__init__(message)
        self.status = status


@dataclass
class ZeekVehicle:
    unit_id: str
    name: str
    brand: str = ""
    model: str = ""
    plates: str = ""


@dataclass
class ZeekSession:
    token: str
    client_id: str
    client_name: str
    vehicles: List[ZeekVehicle] = field(default_factory=list)


class PositionList(list):
    """Positions read from a Zeek reply. `unreadable` counts records that were skipped
    because a field was missing or malformed."""

    unreadable: int = 0


@dataclass
class ZeekPosition:
    unit_id: str
    recorded_at: datetime
    latitude: float
    longitude: float
    speed: Optional[float] = None
    heading: Optional[int] = None
    ignition: Optional[str] = None
    odometer: Optional[int] = None
    event_code: Optional[int] = None


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(element: ET.Element) -> Dict[str, str]:
    """Child elements by local name. Zeek mixes several XML namespaces."""
    return {_local_name(child.tag): (child.text or "").strip() for child in element}


def _iter_local(element: ET.Element, name: str):
    return (e for e in element.iter() if _local_name(e.tag) == name)


def _parse_xml(content: bytes) -> ET.Element:
    try:
        return ET.fromstring(content)
    except ET.ParseError as e:
        raise ZeekError(f"Zeek GPS sent a reply that isn't valid XML: {e}") from e


def convert_coordinate(value: int) -> float:
    """Turn Zeek's whole-number coordinate into decimal degrees.

    Zeek sends degrees and minutes with three decimals and no dot, so
    2408964 means 24°08.964' and -11019984 means -110°19.984'.
    """
    sign = -1 if value < 0 else 1
    digits = str(abs(int(value)))
    degrees = int(digits[:-5] or 0)
    minutes = int(digits[-5:]) / 1000
    if minutes >= 60:
        raise ValueError(f"coordinate {value} has {minutes} minutes")
    return sign * (degrees + minutes / 60)


# .NET can write up to 7 fractional digits; Python 3.10 reads at most 6.
_EXTRA_FRACTION = re.compile(r"(\.\d{6})\d+")


def _parse_utc(value: str) -> datetime:
    # Zeek sends naive timestamps in UTC, e.g. 2026-11-30T17:20:49.
    text = _EXTRA_FRACTION.sub(r"\1", value.strip())
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _optional_number(value: str, cast):
    if value in (None, ""):
        return None
    try:
        return cast(value)
    except ValueError:
        return None


async def _post(base_url: str, method: str, data: dict, timeout: float) -> bytes:
    async with httpx.AsyncClient(timeout=timeout) as client:
        response = await client.post(f"{base_url.rstrip('/')}/{method}", data=data)
        response.raise_for_status()
        return response.content


async def authenticate(
    username: str,
    password: str,
    license_key: str,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> ZeekSession:
    """Sign in with AutentificaUsuario and return the token and the account's vehicles."""
    content = await _post(
        base_url,
        "AutentificaUsuario",
        {"usuario": username, "contrasenya": password, "licencia": license_key},
        timeout,
    )
    root = _parse_xml(content)
    fields = _children(root)
    status = fields.get("Estatus")
    token = fields.get("Token", "")
    if not status:
        # Zeek answers with an empty (nil) reply when it doesn't recognize the account.
        raise ZeekAuthError("Zeek GPS didn't recognize the username, password or license key.")
    if status != AUTH_STATUS_OK or token in ("", "0"):
        raise ZeekAuthError(
            f"Zeek GPS refused the sign-in with status {status}. Check the username, password "
            "and license key, and that the Zeek GPS account is active and has API access.",
            status=status,
        )

    vehicles = []
    for vehicle in _iter_local(root, "Vehiculo"):
        v = _children(vehicle)
        if not v.get("Unidad"):
            continue
        vehicles.append(
            ZeekVehicle(
                unit_id=v["Unidad"],
                name=v.get("Descripcion") or v["Unidad"],
                brand=v.get("Marca", ""),
                model=v.get("Modelo", ""),
                plates=v.get("Placas", ""),
            )
        )
    return ZeekSession(
        token=token,
        client_id=fields.get("Cliente", ""),
        client_name=fields.get("ClienteNombre", ""),
        vehicles=vehicles,
    )


async def get_latest_positions(
    token: str,
    license_key: str,
    client_id: str,
    unit_ids: List[str],
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> PositionList:
    """Get the latest position of each unit with one UltimasUbicaciones call.

    Units that never reported a valid position are left out of the reply.
    """
    if not unit_ids:
        return PositionList()
    content = await _post(
        base_url,
        "UltimasUbicaciones",
        {"token": token, "licencia": license_key, "cliente": client_id, "unidades": unit_ids},
        timeout,
    )
    return _parse_positions(content)


def _position(p: Dict[str, str], unit_id: Optional[str]) -> ZeekPosition:
    """Raises ValueError (or KeyError) for a record with a missing or impossible field."""
    resolved_unit = p.get("Unidad") or unit_id
    if not resolved_unit:
        raise ValueError("position has no vehicle id")
    latitude = convert_coordinate(int(p["Latitud"]))
    longitude = convert_coordinate(int(p["Longitud"]))
    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        raise ValueError(f"position {latitude}, {longitude} is outside the globe")
    return ZeekPosition(
        unit_id=resolved_unit,
        recorded_at=_parse_utc(p["Fecha"]),
        latitude=latitude,
        longitude=longitude,
        speed=_optional_number(p.get("Velocidad"), float),
        heading=_optional_number(p.get("DefOrientacion"), int),
        ignition=p.get("Ignicion") or None,
        odometer=_optional_number(p.get("defOdometro"), int),
        event_code=_optional_number(p.get("GPSIO"), int),
    )


def _parse_positions(content: bytes, unit_id: Optional[str] = None) -> PositionList:
    """Read every Ubicacion in a reply, skipping (and counting) unreadable ones.

    Parsed incrementally, so a multi-day history reply (about 4 MB of XML per
    active vehicle per day) doesn't sit in memory as a whole element tree.
    """
    positions = PositionList()
    try:
        for _, element in ET.iterparse(io.BytesIO(content), events=("end",)):
            if _local_name(element.tag) != "Ubicacion":
                continue
            try:
                positions.append(_position(_children(element), unit_id))
            except (KeyError, ValueError):
                positions.unreadable += 1
            element.clear()
    except ET.ParseError as e:
        raise ZeekError(f"Zeek GPS sent a reply that isn't valid XML: {e}") from e
    return positions


# Historial doesn't read fechaini/fechafin as UTC (asking for 07:00-08:00 returned
# points stamped 18:00 UTC), so the request window is padded on both sides and
# the reply is trimmed to the asked window using each point's UTC Fecha.
HISTORY_WINDOW_PADDING = timedelta(days=1)


async def get_history(
    token: str,
    license_key: str,
    client_id: str,
    unit_id: str,
    start: datetime,
    end: datetime,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> PositionList:
    """Get every position one unit reported between start and end (UTC), oldest first."""
    padded_start = (start - HISTORY_WINDOW_PADDING).astimezone(timezone.utc).replace(tzinfo=None)
    padded_end = (end + HISTORY_WINDOW_PADDING).astimezone(timezone.utc).replace(tzinfo=None)
    content = await _post(
        base_url,
        "Historial",
        {
            "token": token,
            "licencia": license_key,
            "cliente": client_id,
            "unidad": unit_id,
            "fechaini": padded_start.isoformat(timespec="seconds"),
            "fechafin": padded_end.isoformat(timespec="seconds"),
        },
        timeout,
    )
    parsed = _parse_positions(content, unit_id=unit_id)
    positions = PositionList(sorted((p for p in parsed if start <= p.recorded_at <= end), key=lambda p: p.recorded_at))
    positions.unreadable = parsed.unreadable
    return positions
