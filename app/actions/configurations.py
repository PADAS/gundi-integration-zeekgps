"""Zeek GPS action configurations."""

import pydantic

from app.actions.core import (
    AuthActionConfiguration,
    ExecutableActionMixin,
    GenericActionConfiguration,
    PullActionConfiguration,
)
from app.services.errors import ConfigurationNotFound
from app.services.utils import (
    FieldWithUIOptions,
    GlobalUISchemaOptions,
    UIOptions,
    find_config_for_action,
)


class AuthenticateConfig(AuthActionConfiguration, ExecutableActionMixin):
    """Signs in to Zeek GPS with the username, password and license key, and shows the account name and how many vehicles it has."""

    username: str = FieldWithUIOptions(
        ...,
        title="Username",
        description="The username you use to sign in to Zeek GPS.",
        examples=["field.team"],
        ui_options=UIOptions(placeholder="e.g. field.team"),
    )
    password: pydantic.SecretStr = FieldWithUIOptions(
        ...,
        title="Password",
        description="The password of that Zeek GPS account.",
        examples=["••••••••"],
        format="password",
        ui_options=UIOptions(placeholder="Your Zeek GPS password"),
    )
    license_key: pydantic.SecretStr = FieldWithUIOptions(
        ...,
        title="License Key",
        description="The API license key Zeek GPS gives the account. Ask Zeek GPS support if you don't have one.",
        examples=["ABCD1234EFGH56"],
        format="password",
        ui_options=UIOptions(placeholder="e.g. ABCD1234EFGH56"),
    )

    ui_global_options = GlobalUISchemaOptions(
        order=["username", "password", "license_key"],
    )


class PullObservationsConfig(PullActionConfiguration):
    """Every 10 minutes, fetches the latest position of every vehicle on the Zeek GPS account and sends the new ones to Gundi, with speed, heading, ignition, odometer and event code. The first time a vehicle is seen, its recent track is loaded too."""

    subject_type: str = FieldWithUIOptions(
        ...,
        title="Subject Type",
        description="What the GPS devices are on. EarthRanger shows every tracked item as this type.",
        examples=["boat"],
        min_length=1,
        ui_options=UIOptions(placeholder="e.g. boat"),
    )
    days_to_load: int = FieldWithUIOptions(
        3,
        ge=1,
        le=7,
        title="Days to Load on First Run",
        description=(
            "The first time a vehicle is seen, its track from this many days back is loaded. "
            "After that, only new positions are sent."
        ),
        examples=[3],
        ui_options=UIOptions(widget="range"),
    )

    ui_global_options = GlobalUISchemaOptions(
        order=["subject_type", "days_to_load", "run_on_schedule"],
    )


class ReloadHistoryConfig(ExecutableActionMixin, GenericActionConfiguration):
    """Clears what this route remembers about each vehicle, so the next Fetch Vehicle Positions run loads every vehicle's history again for its Days to Load on First Run. Positions EarthRanger already has are sent again with the same times."""

    confirm: bool = FieldWithUIOptions(
        False,
        title="Load History Again",
        description="Tick this, then run the action, to load every vehicle's history again on the next run.",
        examples=[True],
    )

    ui_global_options = GlobalUISchemaOptions(
        order=["confirm"],
    )


def get_auth_config(integration) -> AuthenticateConfig:
    """Read the Zeek GPS sign-in settings saved on the integration."""
    auth_config = find_config_for_action(
        configurations=integration.configurations,
        action_id="auth",
    )
    if not auth_config:
        raise ConfigurationNotFound(
            f"Zeek GPS sign-in settings for integration {integration.id} are missing. "
            "Add them in the Auth action in the portal."
        )
    return AuthenticateConfig.parse_obj(auth_config.data)
