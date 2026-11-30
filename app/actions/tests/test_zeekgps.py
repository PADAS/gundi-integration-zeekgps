import inspect
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

import pytest

from app.actions import handlers, zeekgps_client
from app.actions.configurations import AuthenticateConfig, PullObservationsConfig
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
    <Fecha xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">2026-11-30T17:20:49</Fecha>
    <Velocidad xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">12</Velocidad>
    <GPSIO xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">3</GPSIO>
    <defOdometro xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">16507</defOdometro>
    <DefOrientacion xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">355</DefOrientacion>
    <Ignicion xmlns="http://cmovil.coordenada.info/CMovilRastreoEstaticoWS/">on</Ignicion>
  </Ubicacion>
</ArrayOfUbicacion>"""

AUTH_DATA = {"username": "user", "password": "secret", "license_key": "LIC-1"}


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
    assert p.recorded_at == datetime(2026, 11, 30, 17, 20, 49, tzinfo=timezone.utc)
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
        return dict(store.get(action_id, {}))

    async def set_state(integration_id, action_id, state, source_id="no-source"):
        store[action_id] = state

    send = mock.AsyncMock()
    log = mock.AsyncMock()
    pull = inspect.unwrap(handlers.action_pull_observations)
    replies = {"AutentificaUsuario": AUTH_OK, "UltimasUbicaciones": POSITIONS}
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
        "recorded_at": "2026-11-30T17:20:49+00:00",
        "location": {"lat": pytest.approx(24.1494), "lon": pytest.approx(-110.333067)},
        "additional": {
            "speed_kmph": 12.0,
            "heading": 355,
            "ignition": "on",
            "odometer": 16507,
            "event_code": 3,
        },
    }
    assert store["pull_observations"] == {"UNIT-1": "2026-11-30T17:20:49+00:00"}
    # UNIT-2 sent no position, which is logged on each run.
    assert log.await_count == 2
    assert "1 of 2 vehicles" in log.await_args.kwargs["title"]


def test_subject_type_is_required_and_suggests_boat():
    schema = PullObservationsConfig.schema()
    assert "subject_type" in schema["required"]
    assert schema["properties"]["subject_type"]["examples"] == ["boat"]
    with pytest.raises(ValueError):
        PullObservationsConfig()
    with pytest.raises(ValueError):
        PullObservationsConfig(subject_type="")


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig])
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
    ],
)
def test_actions_have_portal_title(action, title):
    assert action.action_title == title


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig])
def test_settings_have_portal_description(model):
    # The portal shows the settings class docstring as the action's description.
    assert len(model.schema()["description"]) > 40


@pytest.mark.parametrize("model", [AuthenticateConfig, PullObservationsConfig])
def test_form_order_lists_every_field(model):
    # The portal refuses to draw a form whose ui:order leaves a field out.
    order = model.ui_schema()["ui:order"]
    assert set(order) == set(model.schema()["properties"])
