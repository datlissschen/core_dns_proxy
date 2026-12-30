import ipaddress
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "Config" / "config.toml"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


class ConfigError(Exception):
    """The configuration file is missing or contains invalid values."""


@dataclass(frozen=True)
class ServerConfig:
    port: int = 5300
    ipv4_address: str = "0.0.0.0"
    ipv6_address: str = "::"
    enable_ipv6: bool = True


@dataclass(frozen=True)
class LoggingConfig:
    level: str = "INFO"


@dataclass(frozen=True)
class ChainConfig:
    handlers: list[str] = field(default_factory=lambda: ["upstream"])


@dataclass(frozen=True)
class UpstreamConfig:
    servers: list[str] = field(default_factory=lambda: ["8.8.8.8", "1.1.1.1"])
    timeout: float = 2.0


@dataclass(frozen=True)
class Config:
    server: ServerConfig = field(default_factory=ServerConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    chain: ChainConfig = field(default_factory=ChainConfig)
    upstream: UpstreamConfig = field(default_factory=UpstreamConfig)


def load_config(path: Path = DEFAULT_CONFIG_PATH) -> Config:
    try:
        with open(path, "rb") as file:
            data = tomllib.load(file)
    except OSError as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error
    except ValueError as error:  # Invalid TOML or not UTF-8
        raise ConfigError(f"{path} is not valid TOML: {error}") from error

    section_types = {section.name: section.type for section in fields(Config)}
    _reject_unknown(data, section_types, "section")
    config = Config(**{name: _read_section(section_types[name], name, values) for name, values in data.items()})
    _validate(config)
    return config


def _read_section(section_type: type, name: str, values: object) -> object:
    if not isinstance(values, dict):
        raise ConfigError(f"[{name}] must be a section")

    defaults = section_type()
    _reject_unknown(values, [entry.name for entry in fields(section_type)], f"setting in [{name}]")
    for key, value in values.items():
        expected = type(getattr(defaults, key))
        # type() is used because True also counts as an int.
        if type(value) is not expected and not (expected is float and type(value) is int):
            raise ConfigError(f"{name}.{key} must be of type {expected.__name__}, got {value!r}")
        if expected is list and not all(isinstance(item, str) for item in value):
            raise ConfigError(f"{name}.{key} may only contain text values")
    return section_type(**values)


def _reject_unknown(values, allowed, label: str) -> None:
    unknown = sorted(set(values) - set(allowed))
    if unknown:
        raise ConfigError(f"Unknown {label}: {', '.join(unknown)}")


def _validate(config: Config) -> None:
    if not 1 <= config.server.port <= 65535:
        raise ConfigError("server.port must be between 1 and 65535")
    _check_address("server.ipv4_address", config.server.ipv4_address, version=4)
    _check_address("server.ipv6_address", config.server.ipv6_address, version=6)

    if config.logging.level not in LOG_LEVELS:
        raise ConfigError(f"logging.level must be one of {', '.join(LOG_LEVELS)}")

    if not config.upstream.servers:
        raise ConfigError("upstream.servers must contain at least one address")
    for address in config.upstream.servers:
        _check_address("upstream.servers", address)
    if not 0 < config.upstream.timeout <= 60:
        raise ConfigError("upstream.timeout must be greater than 0 and at most 60")


def _check_address(key: str, value: str, version: int | None = None) -> None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ConfigError(f"{key}: {value!r} is not an IP address") from error
    if version is not None and address.version != version:
        raise ConfigError(f"{key}: {value!r} is not an IPv{version} address")