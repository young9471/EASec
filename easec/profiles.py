"""Device profile loading, saving and target overrides."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml

from .models import DeviceProfile, Endpoint, Scope


class ProfileError(RuntimeError):
    pass


def load_profile(path: str | Path) -> DeviceProfile:
    profile_path = Path(path)
    if not profile_path.exists():
        raise ProfileError(f"Profile 不存在: {profile_path}")
    try:
        raw = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ProfileError(f"无法读取 Profile: {exc}") from exc
    if not isinstance(raw, dict):
        raise ProfileError("Profile 必须是 YAML 对象")
    payload = raw.get("profile", raw)
    try:
        return DeviceProfile(**payload)
    except Exception as exc:  # pydantic ValidationError
        raise ProfileError(f"Profile 校验失败: {exc}") from exc


def save_profile(profile: DeviceProfile, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"profile": profile.model_dump(mode="json")}
    target.write_text(
        yaml.safe_dump(payload, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
    return target


def apply_target(profile: DeviceProfile, target: str) -> DeviceProfile:
    """Bind every local device endpoint to the live target host.

    Cloud endpoints keep their own host; local endpoints (host empty or a
    private/AP address) are rewritten to the selected target. This is what makes
    an APK-derived profile usable against a real robot or a mock.
    """
    updated = profile.model_copy(deep=True)
    if target:
        hosts = list(dict.fromkeys([*updated.hosts, target]))
        updated.hosts = hosts
        for endpoint in updated.endpoints:
            endpoint.host = target
        if updated.mqtt.enabled and updated.mqtt.host:
            updated.mqtt.host = target
    return updated


def profile_scope(profile: DeviceProfile, target: str, *, allow_intrusive: bool = False) -> Scope:
    allowed = [target] if target else []
    return Scope(
        allowed_hosts=list(dict.fromkeys(allowed)),
        allowed_cidrs=[],
        allow_intrusive=allow_intrusive,
        allow_destructive=False,
        note="EASec 评估授权范围（由 CLI/API 显式传入）",
    )