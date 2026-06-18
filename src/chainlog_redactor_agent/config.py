from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when a configuration file is invalid or unsafe."""


_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_ALLOWED_FLAGS = {
    "ASCII": re.ASCII,
    "IGNORECASE": re.IGNORECASE,
    "MULTILINE": re.MULTILINE,
    "DOTALL": re.DOTALL,
}
_SEVERITIES = {"debug", "info", "notice", "warning", "error", "critical"}
_FORBIDDEN_SOURCE_TERMS = (
    "chrome\\user data",
    "edge\\user data",
    "firefox\\profiles",
    "mozilla\\firefox",
    "login data",
    "cookies",
    "cookie.sqlite",
    "web data",
    "keychain",
)

DEFAULT_REDACTION_RULES: list[dict[str, Any]] = [
    {
        "name": "email",
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "placeholder": "[REDACTED_EMAIL]",
    },
    {
        "name": "ipv4",
        "pattern": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
        "placeholder": "[REDACTED_IP]",
    },
    {
        "name": "bearer_token",
        "pattern": r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b",
        "placeholder": "[REDACTED_BEARER_TOKEN]",
        "flags": ["IGNORECASE"],
    },
    {
        "name": "secret_assignment",
        "pattern": r"\b(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*[\"']?[^\"'\s,;]+",
        "placeholder": "[REDACTED_SECRET_ASSIGNMENT]",
        "flags": ["IGNORECASE"],
    },
    {
        "name": "jwt",
        "pattern": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "placeholder": "[REDACTED_JWT]",
    },
    {
        "name": "github_token",
        "pattern": r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
        "placeholder": "[REDACTED_GITHUB_TOKEN]",
    },
]


@dataclass(frozen=True)
class AgentConfig:
    name: str
    poll_interval_seconds: float
    max_lines_per_source: int
    event_window_seconds: int
    max_samples_per_event: int
    checkpoint_path: Path


@dataclass(frozen=True)
class SourceConfig:
    id: str
    public_name: str
    type: str
    path: Path
    glob: str = "*.log"
    recursive: bool = False
    encoding: str = "utf-8"
    start_at: str = "end"


@dataclass(frozen=True)
class RedactionRuleConfig:
    name: str
    pattern: str
    placeholder: str
    flags: int = 0

    def compile(self) -> re.Pattern[str]:
        return re.compile(self.pattern, self.flags)


@dataclass(frozen=True)
class MatcherConfig:
    name: str
    pattern: str
    severity: str
    event_type: str
    summary: str
    tags: tuple[str, ...] = field(default_factory=tuple)
    flags: int = 0
    window_seconds: int | None = None

    def compile(self) -> re.Pattern[str]:
        return re.compile(self.pattern, self.flags)


@dataclass(frozen=True)
class ChainlogOutputConfig:
    enabled: bool = False
    endpoint_url: str | None = None
    api_key: str | None = None
    timeout_seconds: float = 10.0
    extra_headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DiscordOutputConfig:
    enabled: bool = False
    webhook_url: str | None = None
    username: str = "Chainlog Redactor"
    timeout_seconds: float = 10.0


@dataclass(frozen=True)
class JsonlOutputConfig:
    enabled: bool = False
    path: Path | None = None


@dataclass(frozen=True)
class OutputsConfig:
    chainlog: ChainlogOutputConfig = field(default_factory=ChainlogOutputConfig)
    discord: DiscordOutputConfig = field(default_factory=DiscordOutputConfig)
    jsonl: JsonlOutputConfig = field(default_factory=JsonlOutputConfig)

    def enabled_names(self) -> list[str]:
        names: list[str] = []
        if self.chainlog.enabled:
            names.append("chainlog")
        if self.discord.enabled:
            names.append("discord")
        if self.jsonl.enabled:
            names.append("jsonl")
        return names


@dataclass(frozen=True)
class AppConfig:
    agent: AgentConfig
    sources: tuple[SourceConfig, ...]
    redaction_rules: tuple[RedactionRuleConfig, ...]
    matchers: tuple[MatcherConfig, ...]
    outputs: OutputsConfig


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path).expanduser().resolve()
    try:
        with config_path.open("r", encoding="utf-8-sig") as fh:
            raw = json.load(fh)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {config_path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_path}: {exc}") from exc
    return parse_config(raw, base_dir=config_path.parent)


def parse_config(raw: dict[str, Any], base_dir: str | Path | None = None) -> AppConfig:
    if not isinstance(raw, dict):
        raise ConfigError("config root must be an object")
    base = Path(base_dir or Path.cwd()).resolve()
    agent = _parse_agent(_object(raw.get("agent", {}), "agent"), base)
    sources = tuple(_parse_source(item, base, index) for index, item in enumerate(_list(raw.get("sources"), "sources")))
    if not sources:
        raise ConfigError("sources must include at least one explicitly configured file or directory")
    redaction_raw = _object(raw.get("redaction", {}), "redaction")
    redaction_rules = tuple(_parse_redaction_rules(redaction_raw))
    matchers = tuple(_parse_matcher(item, index) for index, item in enumerate(_list(raw.get("matchers"), "matchers")))
    if not matchers:
        raise ConfigError("matchers must include at least one public-safe event matcher")
    outputs = _parse_outputs(_object(raw.get("outputs"), "outputs"), base)
    if not outputs.enabled_names():
        raise ConfigError("at least one output must be enabled")
    return AppConfig(agent=agent, sources=sources, redaction_rules=redaction_rules, matchers=matchers, outputs=outputs)


def summarize_config(config: AppConfig) -> dict[str, Any]:
    return {
        "agent": config.agent.name,
        "sources": [
            {
                "id": source.id,
                "public_name": source.public_name,
                "type": source.type,
                "path": str(source.path),
                "start_at": source.start_at,
            }
            for source in config.sources
        ],
        "redaction_rules": [rule.name for rule in config.redaction_rules],
        "matchers": [matcher.name for matcher in config.matchers],
        "outputs": config.outputs.enabled_names(),
        "checkpoint_path": str(config.agent.checkpoint_path),
    }


def _parse_agent(raw: dict[str, Any], base: Path) -> AgentConfig:
    name = _non_empty_str(raw.get("name", "chainlog-redactor-agent"), "agent.name")
    poll_interval = _positive_float(raw.get("poll_interval_seconds", 2), "agent.poll_interval_seconds")
    max_lines = _positive_int(raw.get("max_lines_per_source", 500), "agent.max_lines_per_source")
    event_window = _non_negative_int(raw.get("event_window_seconds", 30), "agent.event_window_seconds")
    max_samples = _positive_int(raw.get("max_samples_per_event", 3), "agent.max_samples_per_event")
    checkpoint_path = _resolve_local_path(raw.get("checkpoint_path", ".chainlog-redactor-agent/checkpoints.json"), base, "agent.checkpoint_path")
    return AgentConfig(
        name=name,
        poll_interval_seconds=poll_interval,
        max_lines_per_source=max_lines,
        event_window_seconds=event_window,
        max_samples_per_event=max_samples,
        checkpoint_path=checkpoint_path,
    )


def _parse_source(raw: Any, base: Path, index: int) -> SourceConfig:
    source = _object(raw, f"sources[{index}]")
    source_id = _id(source.get("id"), f"sources[{index}].id")
    source_type = _non_empty_str(source.get("type"), f"sources[{index}].type").lower()
    if source_type not in {"file", "directory"}:
        raise ConfigError(f"sources[{index}].type must be 'file' or 'directory'")
    path = _resolve_local_path(source.get("path"), base, f"sources[{index}].path")
    _ensure_no_wildcards(path, f"sources[{index}].path")
    _ensure_not_browser_store(path, f"sources[{index}].path")
    public_name = _non_empty_str(source.get("public_name", source_id), f"sources[{index}].public_name")
    start_at = _non_empty_str(source.get("start_at", "end"), f"sources[{index}].start_at").lower()
    if start_at not in {"beginning", "end"}:
        raise ConfigError(f"sources[{index}].start_at must be 'beginning' or 'end'")
    encoding = _non_empty_str(source.get("encoding", "utf-8"), f"sources[{index}].encoding")
    glob = _non_empty_str(source.get("glob", "*.log"), f"sources[{index}].glob")
    recursive = _bool(source.get("recursive", False), f"sources[{index}].recursive")
    if source_type == "file" and any(char in path.name for char in "*?[]"):
        raise ConfigError(f"sources[{index}].path must name one file, not a glob")
    return SourceConfig(
        id=source_id,
        public_name=public_name,
        type=source_type,
        path=path,
        glob=glob,
        recursive=recursive,
        encoding=encoding,
        start_at=start_at,
    )


def _parse_redaction_rules(raw: dict[str, Any]) -> list[RedactionRuleConfig]:
    rules_raw = raw.get("rules", DEFAULT_REDACTION_RULES)
    rules = _list(rules_raw, "redaction.rules")
    if not rules:
        raise ConfigError("redaction.rules must include at least one rule")
    parsed: list[RedactionRuleConfig] = []
    seen: set[str] = set()
    for index, item in enumerate(rules):
        rule = _object(item, f"redaction.rules[{index}]")
        name = _id(rule.get("name"), f"redaction.rules[{index}].name")
        if name in seen:
            raise ConfigError(f"duplicate redaction rule name: {name}")
        seen.add(name)
        pattern = _non_empty_str(rule.get("pattern"), f"redaction.rules[{index}].pattern")
        placeholder = _non_empty_str(rule.get("placeholder"), f"redaction.rules[{index}].placeholder")
        flags = _parse_flags(rule.get("flags", []), f"redaction.rules[{index}].flags")
        _compile_regex(pattern, flags, f"redaction.rules[{index}].pattern")
        parsed.append(RedactionRuleConfig(name=name, pattern=pattern, placeholder=placeholder, flags=flags))
    return parsed


def _parse_matcher(raw: Any, index: int) -> MatcherConfig:
    matcher = _object(raw, f"matchers[{index}]")
    name = _id(matcher.get("name"), f"matchers[{index}].name")
    pattern = _non_empty_str(matcher.get("pattern"), f"matchers[{index}].pattern")
    flags = _parse_flags(matcher.get("flags", []), f"matchers[{index}].flags")
    _compile_regex(pattern, flags, f"matchers[{index}].pattern")
    severity = _non_empty_str(matcher.get("severity", "notice"), f"matchers[{index}].severity").lower()
    if severity not in _SEVERITIES:
        raise ConfigError(f"matchers[{index}].severity must be one of {sorted(_SEVERITIES)}")
    event_type = _non_empty_str(matcher.get("event_type", "log.redacted.match"), f"matchers[{index}].event_type")
    summary = _non_empty_str(matcher.get("summary", f"Redacted log match: {name}"), f"matchers[{index}].summary")
    tags = tuple(_string_list(matcher.get("tags", []), f"matchers[{index}].tags"))
    window = matcher.get("window_seconds")
    window_seconds = None if window is None else _non_negative_int(window, f"matchers[{index}].window_seconds")
    return MatcherConfig(
        name=name,
        pattern=pattern,
        severity=severity,
        event_type=event_type,
        summary=summary,
        tags=tags,
        flags=flags,
        window_seconds=window_seconds,
    )


def _parse_outputs(raw: dict[str, Any], base: Path) -> OutputsConfig:
    chainlog_raw = _object(raw.get("chainlog", {}), "outputs.chainlog")
    discord_raw = _object(raw.get("discord", {}), "outputs.discord")
    jsonl_raw = _object(raw.get("jsonl", {}), "outputs.jsonl")

    chainlog_enabled = _bool(chainlog_raw.get("enabled", False), "outputs.chainlog.enabled")
    chainlog_url = _optional_url(chainlog_raw.get("endpoint_url"), "outputs.chainlog.endpoint_url")
    if chainlog_enabled and not chainlog_url:
        raise ConfigError("outputs.chainlog.endpoint_url is required when Chainlog output is enabled")
    api_key = chainlog_raw.get("api_key")
    if api_key is not None:
        api_key = _non_empty_str(api_key, "outputs.chainlog.api_key")
    extra_headers = _string_dict(chainlog_raw.get("extra_headers", {}), "outputs.chainlog.extra_headers")
    chainlog = ChainlogOutputConfig(
        enabled=chainlog_enabled,
        endpoint_url=chainlog_url,
        api_key=api_key,
        timeout_seconds=_positive_float(chainlog_raw.get("timeout_seconds", 10), "outputs.chainlog.timeout_seconds"),
        extra_headers=extra_headers,
    )

    discord_enabled = _bool(discord_raw.get("enabled", False), "outputs.discord.enabled")
    discord_url = _optional_url(discord_raw.get("webhook_url"), "outputs.discord.webhook_url")
    if discord_enabled and not discord_url:
        raise ConfigError("outputs.discord.webhook_url is required when Discord output is enabled")
    discord = DiscordOutputConfig(
        enabled=discord_enabled,
        webhook_url=discord_url,
        username=_non_empty_str(discord_raw.get("username", "Chainlog Redactor"), "outputs.discord.username"),
        timeout_seconds=_positive_float(discord_raw.get("timeout_seconds", 10), "outputs.discord.timeout_seconds"),
    )

    jsonl_enabled = _bool(jsonl_raw.get("enabled", False), "outputs.jsonl.enabled")
    jsonl_path = None
    if jsonl_enabled:
        jsonl_path = _resolve_local_path(jsonl_raw.get("path"), base, "outputs.jsonl.path")
    jsonl = JsonlOutputConfig(enabled=jsonl_enabled, path=jsonl_path)

    return OutputsConfig(chainlog=chainlog, discord=discord, jsonl=jsonl)


def _parse_flags(raw: Any, field: str) -> int:
    flags = 0
    for item in _string_list(raw, field):
        flag_name = item.upper()
        if flag_name not in _ALLOWED_FLAGS:
            raise ConfigError(f"{field} contains unsupported regex flag: {item}")
        flags |= _ALLOWED_FLAGS[flag_name]
    return flags


def _resolve_local_path(raw: Any, base: Path, field: str) -> Path:
    value = _non_empty_str(raw, field)
    if _SCHEME_RE.match(value):
        raise ConfigError(f"{field} must be a local filesystem path, not a URL")
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    return path.resolve()


def _ensure_no_wildcards(path: Path, field: str) -> None:
    if any(char in str(path) for char in "*?[]"):
        raise ConfigError(f"{field} must not contain wildcards; use source.glob for directory sources")


def _ensure_not_browser_store(path: Path, field: str) -> None:
    lowered = str(path).lower()
    if any(term in lowered for term in _FORBIDDEN_SOURCE_TERMS):
        raise ConfigError(f"{field} looks like a browser, cookie, or credential store path; refusing to watch it")


def _optional_url(raw: Any, field: str) -> str | None:
    if raw is None:
        return None
    value = _non_empty_str(raw, field)
    if not _URL_RE.match(value):
        raise ConfigError(f"{field} must start with http:// or https://")
    return value


def _compile_regex(pattern: str, flags: int, field: str) -> None:
    try:
        re.compile(pattern, flags)
    except re.error as exc:
        raise ConfigError(f"{field} is not a valid regex: {exc}") from exc


def _object(raw: Any, field: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"{field} must be an object")
    return raw


def _list(raw: Any, field: str) -> list[Any]:
    if not isinstance(raw, list):
        raise ConfigError(f"{field} must be a list")
    return raw


def _string_list(raw: Any, field: str) -> list[str]:
    values = _list(raw, field)
    output: list[str] = []
    for index, item in enumerate(values):
        output.append(_non_empty_str(item, f"{field}[{index}]"))
    return output


def _string_dict(raw: Any, field: str) -> dict[str, str]:
    value = _object(raw, field)
    output: dict[str, str] = {}
    for key, item in value.items():
        output[_non_empty_str(key, f"{field}.key")] = _non_empty_str(item, f"{field}.{key}")
    return output


def _id(raw: Any, field: str) -> str:
    value = _non_empty_str(raw, field)
    if not _ID_RE.match(value):
        raise ConfigError(f"{field} must contain only letters, numbers, dot, underscore, and hyphen")
    return value


def _non_empty_str(raw: Any, field: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ConfigError(f"{field} must be a non-empty string")
    return raw.strip()


def _bool(raw: Any, field: str) -> bool:
    if not isinstance(raw, bool):
        raise ConfigError(f"{field} must be true or false")
    return raw


def _positive_int(raw: Any, field: str) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or raw <= 0:
        raise ConfigError(f"{field} must be a positive integer")
    return raw


def _non_negative_int(raw: Any, field: str) -> int:
    if not isinstance(raw, int) or isinstance(raw, bool) or raw < 0:
        raise ConfigError(f"{field} must be a non-negative integer")
    return raw


def _positive_float(raw: Any, field: str) -> float:
    if not isinstance(raw, (int, float)) or isinstance(raw, bool) or raw <= 0:
        raise ConfigError(f"{field} must be a positive number")
    return float(raw)
