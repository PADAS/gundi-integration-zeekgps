import asyncio
import inspect
import json
import uuid
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

import pytest

from app.actions import handlers, zeekgps_client
from app.actions.configurations import AuthenticateConfig, PullObservationsConfig, ReloadHistoryConfig
from app.actions.zeekgps_client import (
    ZeekAuthError,
    ZeekError,
    authenticate,
    convert_coordinate,
    get_latest_positions,
)

AUTH_OK = b"""<?xml version="1.0" encoding="utf-8"?>
<UsuarioAutorizado xmlns="http://cmovil.coordenada.info/CMovilApi3WS/">
  <ID xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">42</ID>
  <Cliente xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">7001</Cliente>
  <ClienteNombre xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">TEST ACCOUNT</ClienteNombre>
  <Token xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">123456789</Token>
  <Vehiculos xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">
    <Vehiculo><Unidad>UNIT-1</Unidad><Descripcion>BOAT ONE</Descripcion><Marca>B</Marca></Vehiculo>
    <Vehiculo><Unidad>UNIT-2</Unidad><Descripcion>BOAT TWO</Descripcion></Vehiculo>
    <Vehiculo><Unidad></Unidad><Descripcion>NO UNIT</Descripcion></Vehiculo>
  </Vehiculos>
  <Estatus xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">1</Estatus>
</UsuarioAutorizado>"""

AUTH_REFUSED = b"""<?xml version="1.0" encoding="utf-8"?>
<UsuarioAutorizado xmlns="http://cmovil.coordenada.info/CMovilApi3WS/">
  <Token xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">0</Token>
  <Estatus xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">3</Estatus>
</UsuarioAutorizado>"""

AUTH_UNKNOWN = b"""<?xml version="1.0" encoding="utf-8"?>
<UsuarioAutorizado xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true"
  xmlns="http://cmovil.coordenada.info/CMovilApi3WS/" />"""

POSITIONS = b"""<?xml version="1.0" encoding="utf-8"?>
<ArrayOfUbicacion xmlns="http://cmovil.coordenada.info/CMovilApi3WS/">
  <Ubicacion>
    <Latitud xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">2408964</Latitud>
    <Longitud xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">-11019984</Longitud>
    <Unidad xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">UNIT-1</Unidad>
    <Fecha xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">2025-11-30T17:20:49</Fecha>
    <Velocidad xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">12</Velocidad>
    <GPSIO xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">3</GPSIO>
    <defOdometro xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">16507</defOdometro>
    <DefOrientacion xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">355</DefOrientacion>
    <Ignicion xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">on</Ignicion>
  </Ubicacion>
</ArrayOfUbicacion>"""

EMPTY_POSITIONS = b"""<?xml version="1.0" encoding="utf-8"?>
<ArrayOfUbicacion xmlns="http://cmovil.coordenada.info/CMovilApi3WS/" />"""

AUTH_DATA = {"username": "user", "password": "secret", "license_key": "LIC-1"}


def history_reply(*stamps):
    """An Historial reply with one point per UTC timestamp, like Zeek sends it (no Unidad)."""
    ns = "http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/"
    points = "".join(
        f'<Ubicacion><Latitud xmlns="{ns}">2408964</Latitud><Longitud xmlns="{ns}">-11019984</Longitud>'
        f'<Fecha xmlns="{ns}">{stamp}</Fecha><Velocidad xmlns="{ns}">5</Velocidad></Ubicacion>'
        for stamp in stamps
    )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<ArrayOfUbicacion xmlns="http://cmovil.coordenada.info/CMovilApi3WS/">{points}</ArrayOfUbicacion>'
    ).encode()


def fake_post(replies):
    async def _post(base_url, method, data, timeout):
        return replies[method]

    return _post


@pytest.mark.parametrize(
    "value, expected",
    [
        (2408964, 24.1494),
        (-11019984, -110.333067),
        (1919250, 19.320833),
        (-9809400, -98.156667),
    ],
)
def test_convert_coordinate(value, expected):
    assert convert_coordinate(value) == pytest.approx(expected, abs=1e-6)


@pytest.mark.asyncio
async def test_authenticate_returns_token_and_vehicles():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"AutentificaUsuario": AUTH_OK})):
        session = await authenticate("user", "secret", "LIC-1")
    assert session.token == "123456789"
    assert session.client_id == "7001"
    assert session.client_name == "TEST ACCOUNT"
    assert [v.unit_id for v in session.vehicles] == ["UNIT-1", "UNIT-2"]
    assert session.vehicles[0].name == "BOAT ONE"


@pytest.mark.asyncio
@pytest.mark.parametrize("reply, status", [(AUTH_REFUSED, "3"), (AUTH_UNKNOWN, None)])
async def test_authenticate_refused(reply, status):
    with mock.patch.object(zeekgps_client, "_post", fake_post({"AutentificaUsuario": reply})):
        with pytest.raises(ZeekAuthError) as error:
            await authenticate("user", "secret", "LIC-1")
    assert error.value.status == status


@pytest.mark.asyncio
async def test_get_latest_positions():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"UltimasUbicaciones": POSITIONS})):
        positions = await get_latest_positions("123", "LIC-1", "7001", ["UNIT-1", "UNIT-2"])
    assert len(positions) == 1
    p = positions[0]
    assert p.unit_id == "UNIT-1"
    assert p.recorded_at == datetime(2025, 11, 30, 17, 20, 49, tzinfo=timezone.utc)
    assert p.latitude == pytest.approx(24.1494)
    assert p.longitude == pytest.approx(-110.333067)
    assert (p.speed, p.heading, p.ignition, p.odometer, p.event_code) == (12.0, 355, "on", 16507, 3)


@pytest.mark.asyncio
async def test_get_latest_positions_with_no_units_skips_the_call():
    with mock.patch.object(zeekgps_client, "_post", side_effect=AssertionError("called")):
        assert await get_latest_positions("123", "LIC-1", "7001", []) == []


@pytest.mark.asyncio
async def test_unreadable_reply_raises():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"UltimasUbicaciones": b"not xml"})):
        with pytest.raises(ZeekError):
            await get_latest_positions("123", "LIC-1", "7001", ["UNIT-1"])


@pytest.mark.asyncio
async def test_action_auth_reports_account():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"AutentificaUsuario": AUTH_OK})):
        result = await handlers.action_auth(None, AuthenticateConfig.parse_obj(AUTH_DATA))
    assert result == {"valid_credentials": True, "account": "TEST ACCOUNT", "vehicles_count": 2}


@pytest.mark.asyncio
async def test_action_auth_reports_refusal():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"AutentificaUsuario": AUTH_REFUSED})):
        result = await handlers.action_auth(None, AuthenticateConfig.parse_obj(AUTH_DATA))
    assert result["valid_credentials"] is False
    assert "status 3" in result["message"]


@pytest.fixture(autouse=True)
def no_history_pause():
    with mock.patch.object(handlers, "HISTORY_REQUEST_PAUSE", 0):
        yield


@pytest.fixture
def integration():
    return SimpleNamespace(
        id=uuid.uuid4(),
        configurations=[SimpleNamespace(action=SimpleNamespace(value="auth"), data=AUTH_DATA)],
    )


@pytest.mark.asyncio
async def test_pull_observations_sends_new_positions_once(integration):
    store = {}

    async def get_state(integration_id, action_id, source_id="no-source"):
        return dict(store.get((action_id, source_id), {}))

    async def set_state(integration_id, action_id, state, source_id="no-source"):
        store[(action_id, source_id)] = state

    send = mock.AsyncMock()
    log = mock.AsyncMock()
    pull = inspect.unwrap(handlers.action_pull_observations)
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": EMPTY_POSITIONS}
    with mock.patch.object(zeekgps_client, "_post", fake_post(replies)), \
            mock.patch.object(handlers, "send_observations_to_gundi", send), \
            mock.patch.object(handlers, "log_action_activity", log), \
            mock.patch.object(handlers.state_manager, "get_state", get_state), \
            mock.patch.object(handlers.state_manager, "set_state", set_state):
        first = await pull(integration, PullObservationsConfig(subject_type="boat"))
        second = await pull(integration, PullObservationsConfig(subject_type="boat"))

    assert first == {"vehicles": 2, "positions_received": 1, "observations_sent": 1}
    assert second == {"vehicles": 2, "positions_received": 1, "observations_sent": 0}
    send.assert_awaited_once()
    observation = send.await_args.kwargs["observations"][0]
    assert observation == {
        "source": "UNIT-1",
        "source_name": "BOAT ONE",
        "type": "tracking-device",
        "subject_type": "boat",
        "recorded_at": "2025-11-30T17:20:49+00:00",
        "location": {"lat": pytest.approx(24.1494), "lon": pytest.approx(-110.333067)},
        "additional": {
            "speed_kmph": 12.0,
            "heading": 355,
            "ignition": "on",
            "odometer": 16507,
            "event_code": 3,
        },
    }
    assert store[("pull_observations", "no-source")] == {"UNIT-1": "2025-11-30T17:20:49+00:00"}
    # First run only: the history load and UNIT-2's missing position (logged once, not every run).
    titles = [call.kwargs["title"] for call in log.await_args_list]
    assert len(titles) == 2
    assert "for 1 vehicle seen for the first time" in titles[0]
    assert titles[-1] == (
        "Zeek GPS didn't send a position for 1 vehicle (BOAT TWO) because it hasn't reported a valid location yet."
    )


def test_subject_type_is_required_and_suggests_boat():
    schema = PullObservationsConfig.schema()
    assert "subject_type" in schema["required"]
    assert schema["properties"]["subject_type"]["examples"] == ["boat"]
    with pytest.raises(ValueError):
        PullObservationsConfig()
    with pytest.raises(ValueError):
        PullObservationsConfig(subject_type="")


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig, ReloadHistoryConfig])
def test_own_fields_have_title_description_and_example(model):
    properties = model.schema()["properties"]
    own_fields = set(properties) - {"run_on_schedule"}
    assert own_fields
    for name in own_fields:
        assert properties[name]["title"], name
        assert properties[name]["description"], name
        assert properties[name]["examples"], name


@pytest.mark.parametrize(
    "action, title",
    [
        (handlers.action_auth, "Authentication"),
        (handlers.action_pull_observations, "Fetch Vehicle Positions from Zeek GPS"),
        (handlers.action_reload_history, "Reload History"),
    ],
)
def test_actions_have_portal_title(action, title):
    assert action.action_title == title


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig, ReloadHistoryConfig])
def test_settings_have_portal_description(model):
    # The portal shows the settings class docstring as the action's description.
    assert len(model.schema()["description"]) > 40


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig, ReloadHistoryConfig])
def test_form_order_lists_every_field(model):
    # The portal refuses to draw a form whose ui:order leaves a field out.
    order = model.ui_schema()["ui:order"]
    assert set(order) == set(model.schema()["properties"])


@pytest.mark.asyncio
async def test_get_history_trims_to_the_window_and_pads_the_request():
    calls = []

    async def _post(base_url, method, data, timeout):
        calls.append(data)
        return history_reply("2026-11-27T23:59:00", "2026-11-28T10:00:00", "2026-11-29T08:00:00", "2026-11-30T00:01:00")

    start = datetime(2026, 11, 28, tzinfo=timezone.utc)
    end = datetime(2026, 11, 30, tzinfo=timezone.utc)
    with mock.patch.object(zeekgps_client, "_post", _post):
        track = await zeekgps_client.get_history("123", "LIC-1", "7001", "UNIT-1", start, end)

    assert [p.recorded_at.isoformat() for p in track] == ["2026-11-28T10:00:00+00:00", "2026-11-29T08:00:00+00:00"]
    assert all(p.unit_id == "UNIT-1" for p in track)
    assert calls[0]["fechaini"] == "2026-11-27T00:00:00"
    assert calls[0]["fechafin"] == "2026-12-01T00:00:00"


@pytest.mark.asyncio
async def test_first_run_loads_history_then_only_new_positions(integration):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    in_window = [(now - timedelta(days=d)).replace(tzinfo=None).isoformat() for d in (2, 1)]
    too_old = (now - timedelta(days=5)).replace(tzinfo=None).isoformat()
    latest_stamp = (now - timedelta(minutes=5)).replace(tzinfo=None).isoformat()
    latest = POSITIONS.replace(b"2025-11-30T17:20:49", latest_stamp.encode())
    replies = {
        "AutentificaUsuario": AUTH_OK,
        "UltimasUbicaciones": latest,
        "Historial": history_reply(too_old, *in_window),
    }
    store = {}

    async def get_state(integration_id, action_id, source_id="no-source"):
        return dict(store.get((action_id, source_id), {}))

    async def set_state(integration_id, action_id, state, source_id="no-source"):
        store[(action_id, source_id)] = dict(state)

    send = mock.AsyncMock()
    pull = inspect.unwrap(handlers.action_pull_observations)
    config = PullObservationsConfig(subject_type="boat", days_to_load=3)
    with mock.patch.object(zeekgps_client, "_post", fake_post(replies)), \
            mock.patch.object(handlers, "send_observations_to_gundi", send), \
            mock.patch.object(handlers, "log_action_activity", mock.AsyncMock()), \
            mock.patch.object(handlers.state_manager, "get_state", get_state), \
            mock.patch.object(handlers.state_manager, "set_state", set_state):
        first = await pull(integration, config)
        second = await pull(integration, config)

    # Two history points inside the 3 days plus the latest position; the 5-day-old point is left out.
    assert first["observations_sent"] == 3
    sent = [o["recorded_at"] for o in send.await_args_list[0].kwargs["observations"]]
    assert sent == [f"{s}+00:00" for s in (*in_window, latest_stamp)]
    assert store[("pull_observations", "no-source")] == {"UNIT-1": f"{latest_stamp}+00:00"}
    assert second["observations_sent"] == 0


def test_days_to_load_is_a_slider_from_1_to_7_starting_at_3():
    field = PullObservationsConfig.schema()["properties"]["days_to_load"]
    assert (field["default"], field["minimum"], field["maximum"]) == (3, 1, 7)
    assert PullObservationsConfig.ui_schema()["days_to_load"]["ui:widget"] == "range"
    with pytest.raises(ValueError):
        PullObservationsConfig(subject_type="boat", days_to_load=8)


def _pull_patches(replies, send, log, store):
    async def get_state(integration_id, action_id, source_id="no-source"):
        return dict(store.get((action_id, source_id), {}))

    async def set_state(integration_id, action_id, state, source_id="no-source"):
        store[(action_id, source_id)] = dict(state)

    return [
        mock.patch.object(zeekgps_client, "_post", replies),
        mock.patch.object(handlers, "send_observations_to_gundi", send),
        mock.patch.object(handlers, "log_action_activity", log),
        mock.patch.object(handlers.state_manager, "get_state", get_state),
        mock.patch.object(handlers.state_manager, "set_state", set_state),
    ]


@pytest.mark.asyncio
async def test_history_out_of_time_is_left_for_a_later_run(integration):
    from contextlib import ExitStack
    send, log, store = mock.AsyncMock(), mock.AsyncMock(), {}
    replies = fake_post({"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": EMPTY_POSITIONS})
    with ExitStack() as stack:
        for p in _pull_patches(replies, send, log, store):
            stack.enter_context(p)
        stack.enter_context(mock.patch.object(handlers, "HISTORY_TIME_BUDGET", handlers.timedelta(seconds=-1)))
        result = await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))

    assert result["observations_sent"] == 0
    assert ("pull_observations", "no-source") not in store
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert "History for 1 vehicle wasn't loaded in this run" in warning["title"]
    assert warning["data"] == {"vehicles": "BOAT ONE"}


@pytest.mark.asyncio
async def test_history_zeek_error_is_logged_and_retried_later(integration):
    from contextlib import ExitStack
    send, log, store = mock.AsyncMock(), mock.AsyncMock(), {}
    replies = fake_post({"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": b"not xml"})
    with ExitStack() as stack:
        for p in _pull_patches(replies, send, log, store):
            stack.enter_context(p)
        result = await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))

    assert result["observations_sent"] == 0
    assert ("pull_observations", "no-source") not in store
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert warning["title"].startswith("History for 1 vehicle (BOAT ONE) wasn't loaded because: ")
    assert "isn't valid XML" in warning["title"]


@pytest.mark.asyncio
async def test_account_without_vehicles_logs_a_warning(integration):
    from contextlib import ExitStack
    no_vehicles = AUTH_OK.replace(b"<Unidad>UNIT-1</Unidad>", b"<Unidad></Unidad>").replace(b"<Unidad>UNIT-2</Unidad>", b"<Unidad></Unidad>")
    send, log, store = mock.AsyncMock(), mock.AsyncMock(), {}
    with ExitStack() as stack:
        for p in _pull_patches(fake_post({"AutentificaUsuario": no_vehicles}), send, log, store):
            stack.enter_context(p)
        result = await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))

    assert result == {"vehicles": 0, "positions_received": 0, "observations_sent": 0}
    assert "TEST ACCOUNT has no vehicles" in log.await_args.kwargs["title"]
    send.assert_not_awaited()


def test_plural_and_names():
    vehicles = {f"U{i}": handlers.ZeekVehicle(f"U{i}", f"BOAT {i}") for i in range(12)}
    assert handlers._plural(1, "vehicle") == "1 vehicle"
    assert handlers._plural(105443, "position") == "105,443 positions"
    assert handlers._names(list(vehicles), vehicles) == ", ".join(f"BOAT {i}" for i in range(10)) + " and 2 more"


@pytest.mark.asyncio
async def test_unreadable_position_is_skipped_and_counted():
    bad = POSITIONS.replace(b"</ArrayOfUbicacion>", b"<Ubicacion><Unidad>UNIT-2</Unidad><Fecha>not a date</Fecha></Ubicacion></ArrayOfUbicacion>")
    with mock.patch.object(zeekgps_client, "_post", fake_post({"UltimasUbicaciones": bad})):
        positions = await get_latest_positions("123", "LIC-1", "7001", ["UNIT-1", "UNIT-2"])
    assert [p.unit_id for p in positions] == ["UNIT-1"]
    assert positions.unreadable == 1


def test_fecha_with_seven_fraction_digits_is_read():
    assert zeekgps_client._parse_utc("2026-11-30T09:45:04.2612045") == datetime(2026, 11, 30, 9, 45, 4, 261204, tzinfo=timezone.utc)


@pytest.mark.asyncio
async def test_gundi_error_for_one_vehicle_doesnt_stop_the_others(integration):
    from contextlib import ExitStack
    two_positions = POSITIONS.replace(
        b"</ArrayOfUbicacion>",
        POSITIONS.split(b"<ArrayOfUbicacion", 1)[1].split(b">", 1)[1].replace(b"UNIT-1", b"UNIT-2"),
    )
    calls = []

    async def send(observations, integration_id):
        calls.append(observations[0]["source"])
        if observations[0]["source"] == "UNIT-1":
            raise RuntimeError("sensors API is down")

    log, store = mock.AsyncMock(), {}
    replies = fake_post({"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": two_positions, "Historial": EMPTY_POSITIONS})
    with ExitStack() as stack:
        for p in _pull_patches(replies, send, log, store):
            stack.enter_context(p)
        result = await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))

    assert sorted(calls) == ["UNIT-1", "UNIT-2"]
    assert result["observations_sent"] == 1
    assert list(store[("pull_observations", "no-source")]) == ["UNIT-2"]
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert "History for 1 vehicle (BOAT ONE) wasn't loaded because: Gundi didn't accept its positions" in warning["title"]


def test_fecha_with_trailing_z_is_read():
    assert zeekgps_client._parse_utc("2025-11-30T17:20:49Z") == datetime(2025, 11, 30, 17, 20, 49, tzinfo=timezone.utc)


@pytest.mark.asyncio
async def test_action_auth_reports_an_unreadable_reply():
    with mock.patch.object(zeekgps_client, "_post", fake_post({"AutentificaUsuario": b"<html>maintenance"})):
        result = await handlers.action_auth(None, AuthenticateConfig.parse_obj(AUTH_DATA))
    assert result["valid_credentials"] is False
    assert "isn't valid XML" in result["message"]


@pytest.mark.asyncio
async def test_no_positions_for_any_vehicle_is_a_warning(integration):
    from contextlib import ExitStack
    send, log, store = mock.AsyncMock(), mock.AsyncMock(), {}
    replies = fake_post({"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": EMPTY_POSITIONS})
    with ExitStack() as stack:
        for p in _pull_patches(replies, send, log, store):
            stack.enter_context(p)
        await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))
    warnings = [c.kwargs["title"] for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING]
    assert warnings == ["No positions were sent because Zeek GPS returned none for any of the 2 vehicles on the account."]


@pytest.mark.asyncio
async def test_history_stopped_mid_send_is_logged_as_partly_sent(integration):
    from contextlib import ExitStack
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stamps = [(now - timedelta(minutes=m)).replace(tzinfo=None).isoformat() for m in range(250, 10, -1)]
    send, log, store = mock.AsyncMock(), mock.AsyncMock(), {}
    replies = fake_post({"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": history_reply(*stamps)})
    with ExitStack() as stack:
        for p in _pull_patches(replies, send, log, store):
            stack.enter_context(p)
        # The send limit passes right after the first batch.
        clock = iter([0.0, 0.0, 0.0] + [10_000.0] * 50)
        stack.enter_context(mock.patch.object(handlers, "_clock", lambda: next(clock)))
        await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))
    assert send.await_count == 1
    assert ("pull_observations", "no-source") not in store
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert warning["title"].startswith("Only part of the history for 1 vehicle was sent in this run")


def _stamps(minutes_ago):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return [(now - timedelta(minutes=m)).replace(tzinfo=None).isoformat() for m in minutes_ago]


async def _run_pull(integration, replies, store, send=None, log=None, extra=()):
    from contextlib import ExitStack
    send = send or mock.AsyncMock()
    log = log or mock.AsyncMock()
    with ExitStack() as stack:
        for p in _pull_patches(fake_post(replies), send, log, store):
            stack.enter_context(p)
        for p in extra:
            stack.enter_context(p)
        result = await inspect.unwrap(handlers.action_pull_observations)(integration, PullObservationsConfig(subject_type="boat"))
    return result, send, log


@pytest.mark.asyncio
async def test_stopped_history_saves_progress_and_the_next_run_carries_on(integration):
    stamps = _stamps(range(300, 10, -1))  # 290 points: two batches of 200 and 90
    latest_stamp = _stamps([5])[0]  # read the clock once, so the assertions can't drift past it
    latest = POSITIONS.replace(b"2025-11-30T17:20:49", latest_stamp.encode())
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": latest, "Historial": history_reply(*stamps)}
    store = {}

    # First run: the send limit passes after the first batch.
    clock = iter([0.0, 0.0, 0.0] + [10_000.0] * 50)
    first, send, _ = await _run_pull(integration, replies, store, extra=[mock.patch.object(handlers, "_clock", lambda: next(clock))])
    assert first["observations_sent"] == 200
    assert store[("pull_observations", "history-progress")] == {"UNIT-1": {"sent_until": f"{stamps[199]}+00:00"}}
    assert ("pull_observations", "no-source") not in store

    # Second run: only what's after the saved point, plus the latest position.
    second, send, _ = await _run_pull(integration, replies, store)
    sent = [o["recorded_at"] for call in send.await_args_list for o in call.kwargs["observations"]]
    assert sent == [f"{s}+00:00" for s in stamps[200:]] + [f"{latest_stamp}+00:00"]
    assert store[("pull_observations", "history-progress")] == {}
    assert store[("pull_observations", "no-source")] == {"UNIT-1": f"{latest_stamp}+00:00"}


@pytest.mark.asyncio
async def test_failing_history_is_given_up_after_three_tries(integration):
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": b"not xml"}
    store = {}
    for attempt in (1, 2):
        result, send, _ = await _run_pull(integration, replies, store)
        assert result["observations_sent"] == 0
        assert store[("pull_observations", "history-progress")] == {"UNIT-1": {"failures": attempt}}

    result, send, log = await _run_pull(integration, replies, store)
    # The latest position goes through the regular path, and later runs don't ask for history again.
    assert result["observations_sent"] == 1
    assert store[("pull_observations", "no-source")] == {"UNIT-1": "2025-11-30T17:20:49+00:00"}
    assert store[("pull_observations", "history-progress")] == {}
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert warning["title"].startswith("History for 1 vehicle (BOAT ONE) wasn't loaded after 3 tries")

    result, send, _ = await _run_pull(integration, replies, store)
    assert result["observations_sent"] == 0


@pytest.mark.parametrize(
    "fields",
    [
        {"Unidad": "", "Latitud": "2408964"},  # no vehicle id
        {"Latitud": "2460000"},  # 60 minutes
        {"Latitud": "9900000"},  # 99 degrees
        {"Longitud": "-19000000"},  # 190 degrees
    ],
)
def test_impossible_records_are_unreadable(fields):
    base = {"Unidad": "UNIT-1", "Fecha": "2025-11-30T17:20:49", "Latitud": "2408964", "Longitud": "-11019984"}
    with pytest.raises(ValueError):
        zeekgps_client._position({**base, **fields}, None)


def test_history_record_without_unidad_uses_the_requested_unit():
    p = zeekgps_client._position({"Fecha": "2025-11-30T17:20:49", "Latitud": "2408964", "Longitud": "-11019984"}, "UNIT-9")
    assert p.unit_id == "UNIT-9"


@pytest.mark.asyncio
async def test_slow_gundi_send_stops_at_the_hard_stop_and_resumes_later(integration):
    stamps = _stamps(range(300, 10, -1))
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": history_reply(*stamps)}
    calls = []

    async def send(observations, integration_id):
        calls.append(len(observations))
        if len(calls) == 2:
            await asyncio.sleep(10)  # hangs past the hard stop

    store = {}
    with mock.patch.object(handlers, "HISTORY_HARD_STOP", handlers.timedelta(seconds=0.05)), \
            mock.patch.object(handlers, "HISTORY_SEND_LIMIT", handlers.timedelta(seconds=30)):
        result, _, log = await _run_pull(integration, replies, store, send=send)

    assert calls[:2] == [200, 90]
    assert store[("pull_observations", "history-progress")] == {"UNIT-1": {"sent_until": f"{stamps[199]}+00:00"}}
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert warning["title"].startswith("Only part of the history for 1 vehicle was sent in this run")


@pytest.mark.asyncio
async def test_state_writes_land_in_order(integration):
    """A slow earlier write can't overwrite a later one."""
    stamps_by_unit = {}
    two_positions = POSITIONS.replace(
        b"</ArrayOfUbicacion>",
        POSITIONS.split(b"<ArrayOfUbicacion", 1)[1].split(b">", 1)[1].replace(b"UNIT-1", b"UNIT-2"),
    )
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": two_positions, "Historial": EMPTY_POSITIONS}
    store, writes = {}, []

    async def get_state(integration_id, action_id, source_id="no-source"):
        return dict(store.get((action_id, source_id), {}))

    async def set_state(integration_id, action_id, state, source_id="no-source"):
        snapshot = json.loads(json.dumps(state))
        if not writes:
            await asyncio.sleep(0.05)  # the first write is slow
        writes.append(snapshot)
        store[(action_id, source_id)] = snapshot

    pull = inspect.unwrap(handlers.action_pull_observations)
    with mock.patch.object(zeekgps_client, "_post", fake_post(replies)), \
            mock.patch.object(handlers, "send_observations_to_gundi", mock.AsyncMock()), \
            mock.patch.object(handlers, "log_action_activity", mock.AsyncMock()), \
            mock.patch.object(handlers.state_manager, "get_state", get_state), \
            mock.patch.object(handlers.state_manager, "set_state", set_state):
        await pull(integration, PullObservationsConfig(subject_type="boat"))

    assert set(store[("pull_observations", "no-source")]) == {"UNIT-1", "UNIT-2"}


@pytest.mark.asyncio
async def test_regular_batches_are_saved_one_by_one(integration):
    """If a later batch of new positions fails, the accepted ones aren't sent again."""
    ns = "http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/"
    units = [f"UNIT-{i}" for i in range(250)]
    vehicles_xml = "".join(f"<Vehiculo><Unidad>{u}</Unidad><Descripcion>{u}</Descripcion></Vehiculo>" for u in units)
    auth = AUTH_OK.split(b"<Vehiculos", 1)[0] + (
        f'<Vehiculos xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">{vehicles_xml}</Vehiculos>'
        '<Estatus xmlns="http://cmovil.coordenada.info/CMovilAutentificacionWS/">1</Estatus></UsuarioAutorizado>'
    ).encode()

    def latest(stamp):
        points = "".join(
            f'<Ubicacion><Latitud xmlns="{ns}">2408964</Latitud><Longitud xmlns="{ns}">-11019984</Longitud>'
            f'<Unidad xmlns="{ns}">{u}</Unidad><Fecha xmlns="{ns}">{stamp}</Fecha></Ubicacion>'
            for u in units
        )
        return f'<ArrayOfUbicacion xmlns="http://cmovil.coordenada.info/CMovilApi3WS/">{points}</ArrayOfUbicacion>'.encode()

    # Every vehicle is already known, so all 250 new positions go through the regular path.
    store = {("pull_observations", "no-source"): {u: "2026-11-30T17:00:00+00:00" for u in units}}
    calls = []

    async def send(observations, integration_id):
        calls.append(len(observations))
        if len(calls) == 2:
            raise RuntimeError("sensors API is down")

    replies = {"AutentificaUsuario": auth, "UltimasUbicaciones": latest("2026-11-30T17:10:00")}
    with pytest.raises(RuntimeError):
        await _run_pull(integration, replies, store, send=send)
    saved = store[("pull_observations", "no-source")]
    assert sum(v == "2026-11-30T17:10:00+00:00" for v in saved.values()) == 200

    calls.clear()
    result, _, _ = await _run_pull(integration, replies, store, send=mock.AsyncMock())
    assert result["observations_sent"] == 50


@pytest.mark.asyncio
async def test_empty_history_for_a_vehicle_that_reported_in_the_window_is_retried(integration):
    latest_stamp = _stamps([5])[0]
    latest = POSITIONS.replace(b"2025-11-30T17:20:49", latest_stamp.encode())
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": latest, "Historial": EMPTY_POSITIONS}
    store = {}
    result, send, log = await _run_pull(integration, replies, store)

    # Nothing is sent or marked: the next run asks Zeek for the history again.
    assert result["observations_sent"] == 0
    assert ("pull_observations", "no-source") not in store
    assert store[("pull_observations", "history-progress")] == {"UNIT-1": {"failures": 1}}
    warning = next(c.kwargs for c in log.await_args_list if c.kwargs["level"] == handlers.LogLevel.WARNING)
    assert "Zeek GPS returned no history although the vehicle reported at" in warning["title"]

    # A later run where Zeek sends the points loads them.
    stamps = _stamps([60, 30])
    replies["Historial"] = history_reply(*stamps)
    result, send, _ = await _run_pull(integration, replies, store)
    sent = [o["recorded_at"] for call in send.await_args_list for o in call.kwargs["observations"]]
    assert sent == [f"{s}+00:00" for s in (*stamps, latest_stamp)]
    assert store[("pull_observations", "history-progress")] == {}


@pytest.mark.asyncio
async def test_vehicle_silent_for_the_whole_window_still_gets_its_latest_position(integration):
    # POSITIONS reports in 2025, long before the 3-day window: empty history is expected.
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": EMPTY_POSITIONS}
    store = {}
    result, _, _ = await _run_pull(integration, replies, store)
    assert result["observations_sent"] == 1
    assert store[("pull_observations", "no-source")] == {"UNIT-1": "2025-11-30T17:20:49+00:00"}


@pytest.mark.asyncio
@pytest.mark.parametrize("confirm, cleared", [(True, True), (False, False)])
async def test_reload_history_clears_saved_state_only_when_confirmed(integration, confirm, cleared):
    pipe = mock.MagicMock()
    pipe.__aenter__ = mock.AsyncMock(return_value=pipe)
    pipe.__aexit__ = mock.AsyncMock(return_value=False)
    pipe.execute = mock.AsyncMock()
    db_client = mock.MagicMock()
    db_client.pipeline.return_value = pipe
    log = mock.AsyncMock()
    with mock.patch.object(handlers.state_manager, "db_client", db_client), \
            mock.patch.object(handlers, "log_action_activity", log):
        result = await inspect.unwrap(handlers.action_reload_history)(integration, ReloadHistoryConfig(confirm=confirm))

    assert result["reloaded"] is cleared
    if cleared:
        prefix = f"integration_state.{integration.id}.pull_observations."
        db_client.pipeline.assert_called_once_with(transaction=True)
        assert pipe.set.call_args.args[0] == prefix + "reset"
        assert pipe.delete.call_args.args == tuple(prefix + s for s in ("no-source", "history-progress", "missing-vehicles"))
        pipe.execute.assert_awaited_once()
        assert log.await_args.kwargs["title"].startswith("Cleared the saved positions for every vehicle")
    else:
        db_client.pipeline.assert_not_called()


def test_reload_history_is_a_manual_action():
    from app.actions import action_handlers
    from app.actions.core import ExecutableActionMixin, PullActionConfiguration
    _, config_model, _ = action_handlers["reload_history"]
    assert issubclass(config_model, ExecutableActionMixin)
    assert not issubclass(config_model, PullActionConfiguration)
    assert not hasattr(handlers.action_reload_history, "crontab_schedule")


@pytest.mark.asyncio
async def test_empty_reply_while_resuming_is_retried(integration):
    """A resumed vehicle that reported after its last sent position can't have an empty history."""
    sent_until = _stamps([120])[0]
    latest_stamp = _stamps([5])[0]
    latest = POSITIONS.replace(b"2025-11-30T17:20:49", latest_stamp.encode())
    store = {("pull_observations", "history-progress"): {"UNIT-1": {"sent_until": f"{sent_until}+00:00"}}}
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": latest, "Historial": EMPTY_POSITIONS}
    result, send, _ = await _run_pull(integration, replies, store)

    assert result["observations_sent"] == 0
    assert ("pull_observations", "no-source") not in store
    assert store[("pull_observations", "history-progress")] == {
        "UNIT-1": {"sent_until": f"{sent_until}+00:00", "failures": 1}
    }


@pytest.mark.asyncio
async def test_pull_running_during_reload_history_doesnt_save_old_state(integration):
    """Reload History clears state while a pull is sending; the pull's later saves are dropped."""
    stamps = _stamps(range(300, 10, -1))
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS, "Historial": history_reply(*stamps)}
    store = {}

    async def send(observations, integration_id):
        if len(observations) == 200:
            # Reload History runs while the first batch is being sent.
            await inspect.unwrap(handlers.action_reload_history)(integration, ReloadHistoryConfig(confirm=True))

    with mock.patch.object(handlers, "_reset_state", _fake_reset(store)):
        await _run_pull(integration, replies, store, send=send)

    # Only the reset marker is left: no positions or progress were written back.
    assert set(store) == {("pull_observations", "reset")}


def _fake_reset(store):
    """Stands in for the Redis transaction: marker and deletes happen in one step."""
    async def reset(integration_id):
        store[("pull_observations", "reset")] = {"id": uuid.uuid4().hex}
        for source_id in ("no-source", "history-progress", "missing-vehicles"):
            store.pop(("pull_observations", source_id), None)
    return reset


@pytest.mark.asyncio
async def test_pull_that_reads_state_during_reload_doesnt_restore_it(integration):
    """Reload History lands between the pull reading the reset marker and reading its state."""
    latest = POSITIONS.replace(b"2025-11-30T17:20:49", _stamps([5])[0].encode())
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": latest}
    store = {("pull_observations", "no-source"): {"UNIT-1": f"{_stamps([30])[0]}+00:00"}}
    reset = _fake_reset(store)

    async def get_state(integration_id, action_id, source_id="no-source"):
        if source_id == "no-source" and ("pull_observations", "reset") not in store:
            await reset(integration_id)  # the reload runs right before the pull reads its state
            return {"UNIT-1": f"{_stamps([30])[0]}+00:00"}  # but the pull still got the old map
        return dict(store.get((action_id, source_id), {}))

    await _run_pull(integration, replies, store, extra=[mock.patch.object(handlers.state_manager, "get_state", get_state)])

    # The pull's reset marker is older than the reload's, so it saved nothing.
    assert set(store) == {("pull_observations", "reset")}
