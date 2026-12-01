"""Minimal Android binary XML (AXML) parser.

Implements enough of the compiled ``AndroidManifest.xml`` format to extract
package identity, permissions, SDK levels, application security flags and
component declarations without pulling in androguard. This keeps EASec usable
on a plain Python install and makes the APP pipeline deterministic.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Chunk types
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

STRING_POOL_UTF8_FLAG = 0x00000100

# Typed value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

NO_ENTRY = 0xFFFFFFFF


class AXMLParseError(ValueError):
    pass


def _decode_len8(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise AXMLParseError("string length out of bounds")
    value = data[offset]
    offset += 1
    if value & 0x80:
        if offset >= len(data):
            raise AXMLParseError("truncated UTF-8 length")
        value = ((value & 0x7F) << 8) | data[offset]
        offset += 1
    return value, offset


def _decode_len16(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise AXMLParseError("UTF-16 length out of bounds")
    value = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    if value & 0x8000:
        if offset + 2 > len(data):
            raise AXMLParseError("truncated UTF-16 length")
        value = ((value & 0x7FFF) << 16) | struct.unpack_from("<H", data, offset)[0]
        offset += 2
    return value, offset


def parse_string_pool(chunk: bytes) -> List[str]:
    if len(chunk) < 28:
        raise AXMLParseError("string pool header too short")
    _type, header_size, _size = struct.unpack_from("<HHI", chunk, 0)
    string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
        "<IIIII", chunk, 8
    )
    if header_size < 28:
        raise AXMLParseError("unsupported string pool header size")
    offsets = []
    cursor = header_size
    for _ in range(string_count):
        if cursor + 4 > len(chunk):
            raise AXMLParseError("string offset table truncated")
        offsets.append(struct.unpack_from("<I", chunk, cursor)[0])
        cursor += 4

    strings: List[str] = []
    base = strings_start
    utf8 = bool(flags & STRING_POOL_UTF8_FLAG)
    for raw_offset in offsets:
        pos = base + raw_offset
        if pos >= len(chunk):
            strings.append("")
            continue
        try:
            if utf8:
                _utf16_len, pos = _decode_len8(chunk, pos)
                byte_len, pos = _decode_len8(chunk, pos)
                raw = chunk[pos : pos + byte_len]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, pos = _decode_len16(chunk, pos)
                raw = chunk[pos : pos + char_len * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except (AXMLParseError, struct.error):
            strings.append("")
    return strings


def _typed_value(data_type: int, data: int, strings: List[str]) -> Any:
    if data_type == TYPE_STRING:
        return strings[data] if 0 <= data < len(strings) else ""
    if data_type == TYPE_INT_BOOLEAN:
        return data != 0
    if data_type == TYPE_INT_DEC:
        return data if data < 0x80000000 else data - 0x100000000
    if data_type == TYPE_INT_HEX:
        return f"0x{data:x}"
    if data_type == TYPE_REFERENCE:
        return f"@0x{data:08x}"
    if data_type == TYPE_ATTRIBUTE:
        return f"?0x{data:08x}"
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", data))[0]
    if data_type in (TYPE_DIMENSION, TYPE_FRACTION):
        return str(data)
    if data_type == TYPE_NULL:
        return None
    return data


def _parse_attributes(
    chunk: bytes,
    chunk_start: int,
    attribute_start: int,
    attribute_size: int,
    attribute_count: int,
    strings: List[str],
) -> List[Dict[str, Any]]:
    attrs: List[Dict[str, Any]] = []
    # ``chunk`` is already sliced at chunk_start, so attributes begin at
    # 16 (chunk header + lineNumber + comment) + attributeStart.
    base = 16 + attribute_start
    for index in range(attribute_count):
        pos = base + index * attribute_size
        if pos + 20 > len(chunk):
            break
        ns_idx, name_idx, raw_idx = struct.unpack_from("<III", chunk, pos)
        _size, _res0, data_type, data = struct.unpack_from("<HBBI", chunk, pos + 12)
        name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
        namespace = strings[ns_idx] if 0 <= ns_idx < len(strings) else ""
        if raw_idx != NO_ENTRY and raw_idx < len(strings):
            value: Any = strings[raw_idx]
        else:
            value = _typed_value(data_type, data, strings)
        attrs.append(
            {
                "namespace": namespace,
                "name": name,
                "value": value,
                "resource_id": data if data_type == TYPE_REFERENCE else None,
            }
        )
    return attrs


class ParsedManifest:
    def __init__(self) -> None:
        self.package: str = ""
        self.version_name: str = ""
        self.version_code: str = ""
        self.min_sdk: str = ""
        self.target_sdk: str = ""
        self.permissions: List[str] = []
        self.application: Dict[str, Any] = {}
        self.components: List[Dict[str, Any]] = []
        self.uses_features: List[str] = []
        self.queries: List[str] = []
        self.raw_elements: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "package": self.package,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "permissions": self.permissions,
            "application": self.application,
            "components": self.components,
            "uses_features": self.uses_features,
            "queries": self.queries,
        }


def _attr(attrs: List[Dict[str, Any]], name: str) -> Any:
    # Prefer the android namespace, then any attribute with the matching name.
    for attr in attrs:
        if attr["name"] == name and attr["namespace"] in (ANDROID_NS, ""):
            return attr["value"]
    for attr in attrs:
        if attr["name"] == name:
            return attr["value"]
    return None


def _str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def parse_axml(data: bytes) -> ParsedManifest:
    if len(data) < 8:
        raise AXMLParseError("file too short")
    chunk_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if chunk_type != RES_XML_TYPE:
        raise AXMLParseError(f"not an AXML document (type=0x{chunk_type:04x})")
    if header_size < 8 or file_size > len(data):
        file_size = min(len(data), max(file_size, 8))

    manifest = ParsedManifest()
    strings: List[str] = []
    offset = header_size
    component_stack: List[Dict[str, Any]] = []

    while offset + 8 <= file_size:
        c_type, c_header, c_size = struct.unpack_from("<HHI", data, offset)
        if c_size < 8 or offset + c_size > len(data):
            break
        chunk = data[offset : offset + c_size]

        if c_type == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(chunk)
        elif c_type == RES_XML_START_ELEMENT_TYPE:
            manifest.raw_elements += 1
            if len(chunk) < 36:
                offset += c_size
                continue
            name_idx = struct.unpack_from("<I", chunk, 20)[0]
            attribute_start, attribute_size, attribute_count = struct.unpack_from(
                "<HHH", chunk, 24
            )
            element_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attrs = _parse_attributes(
                chunk, offset, attribute_start, attribute_size, attribute_count, strings
            )
            value_by_name = {
                a["name"]: a["value"] for a in attrs if a["name"] and a["namespace"] in (ANDROID_NS, "")
            }
            value_by_name.update(
                {a["name"]: a["value"] for a in attrs if a["name"] and a["name"] not in value_by_name}
            )

            if element_name == "manifest":
                manifest.package = _str(value_by_name.get("package")) or manifest.package
                manifest.version_code = _str(value_by_name.get("versionCode"))
                manifest.version_name = _str(value_by_name.get("versionName"))
            elif element_name in ("uses-permission", "uses-permission-sdk-23"):
                perm = _str(value_by_name.get("name"))
                if perm and perm not in manifest.permissions:
                    manifest.permissions.append(perm)
            elif element_name == "uses-sdk":
                manifest.min_sdk = _str(value_by_name.get("minSdkVersion")) or manifest.min_sdk
                manifest.target_sdk = (
                    _str(value_by_name.get("targetSdkVersion")) or manifest.target_sdk
                )
            elif element_name == "uses-feature":
                feature = _str(value_by_name.get("name"))
                if feature:
                    manifest.uses_features.append(feature)
            elif element_name == "application":
                for key in (
                    "debuggable",
                    "allowBackup",
                    "usesCleartextTraffic",
                    "networkSecurityConfig",
                    "label",
                    "name",
                    "extractNativeLibs",
                    "requestLegacyExternalStorage",
                ):
                    if key in value_by_name:
                        manifest.application[key] = value_by_name[key]
            elif element_name in ("activity", "activity-alias", "service", "receiver", "provider"):
                comp = {
                    "type": element_name,
                    "name": _str(value_by_name.get("name")),
                    "exported": value_by_name.get("exported"),
                    "permission": _str(value_by_name.get("permission")),
                    "actions": [],
                    "authorities": _str(value_by_name.get("authorities")),
                }
                manifest.components.append(comp)
                component_stack.append(comp)
            elif element_name == "action" and component_stack:
                action = _str(value_by_name.get("name"))
                if action:
                    component_stack[-1]["actions"].append(action)
            elif element_name == "meta-data" and component_stack:
                meta_name = _str(value_by_name.get("name"))
                if meta_name:
                    component_stack[-1].setdefault("meta_data", []).append(meta_name)
        elif c_type == RES_XML_END_ELEMENT_TYPE:
            if len(chunk) >= 24:
                name_idx = struct.unpack_from("<I", chunk, 20)[0]
                element_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                if element_name in ("activity", "activity-alias", "service", "receiver", "provider"):
                    if component_stack:
                        component_stack.pop()
        offset += c_size

    if not manifest.package:
        raise AXMLParseError("manifest package attribute not found")
    return manifest


def manifest_summary(manifest: ParsedManifest) -> Dict[str, Any]:
    """Human-readable summary used in evidence and API responses."""
    exported = []
    for comp in manifest.components:
        if comp.get("exported") is True:
            exported.append(comp)
    return {
        **manifest.to_dict(),
        "exported_count": len(exported),
    }