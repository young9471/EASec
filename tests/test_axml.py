from __future__ import annotations

from pathlib import Path

import pytest

from easec.app.axml import manifest_summary, parse_axml, parse_string_pool

DODOT_APK = Path(r"F:\CC-projects\Dodot\越疆机器狗_work\ROVER.apk")


def _build_string_pool(strings):
    encoded = []
    for value in strings:
        raw = value.encode("utf-8")
        encoded.append(bytes([len(value), len(raw)]) + raw + b"\x00")
    data = b"".join(encoded)
    offsets = []
    cursor = 0
    for item in encoded:
        offsets.append(cursor)
        cursor += len(item)
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(data)
    header = (
        (1).to_bytes(2, "little")
        + header_size.to_bytes(2, "little")
        + size.to_bytes(4, "little")
        + len(strings).to_bytes(4, "little")
        + (0).to_bytes(4, "little")
        + (0x100).to_bytes(4, "little")
        + strings_start.to_bytes(4, "little")
        + (0).to_bytes(4, "little")
    )
    offset_bytes = b"".join(offset.to_bytes(4, "little") for offset in offsets)
    return header + offset_bytes + data


def test_parse_utf8_string_pool():
    pool = parse_string_pool(_build_string_pool(["hello", "world", "包名"]))
    assert pool == ["hello", "world", "包名"]


@pytest.mark.skipif(not DODOT_APK.exists(), reason="Dodot APK fixture not present")
def test_parse_real_dodot_manifest():
    import zipfile

    with zipfile.ZipFile(DODOT_APK) as archive:
        manifest = parse_axml(archive.read("AndroidManifest.xml"))
    summary = manifest_summary(manifest)
    assert summary["package"] == "cc.dobot.DobotRover"
    assert summary["version_name"] == "1.3.0"
    assert summary["application"]["usesCleartextTraffic"] is True
    assert summary["exported_count"] >= 1
    assert "android.permission.INTERNET" in summary["permissions"]