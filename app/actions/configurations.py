"""Zeek GPS action configurations."""

import pydantic

from app.actions.core import (
    AuthActionConfiguration,
    ExecutableActionMixin,
    PullActionConfiguration,
)
from app.services.errors import ConfigurationNotFound
from app.services.utils import GlobalUISchemaOptions, find_config_for_action


class AuthenticateConfig(AuthActionConfiguration, ExecutableActionMixin):
    """Zeek GPS account sign-in."""

    username: str = pydantic.Field(
        ...,
        title="Username",
        description="Username of the Zeek GPS account.",
    )
    password: pydantic.SecretStr = pydantic.Field(
        ...,
        title="Password",
        description="Password of the Zeek GPS account.",
        format="password",
    )
    license_key: pydantic.SecretStr = pydantic.Field(
        ...,
        title="License Key",
        description="API license key that Zeek GPS gives the account.",
        format="password",
    )

    ui_global_options = GlobalUISchemaOptions(
        order=["username", "password", "license_key"],
    )


class PullObservationsConfig(PullActionConfiguration):
    """Latest vehicle positions from Zeek GPS."""

    subject_type: str = pydantic.Field(
        "vehicle",
        title="Subject Type",
        description="Kind of vehicle the devices are on, for example vehicle or boat.",
    )

    ui_global_options = GlobalUISchemaOptions(
        order=["subject_type"],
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
