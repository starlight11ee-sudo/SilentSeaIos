"""Small OPACK codec for the dictionaries exchanged during device pairing."""

from __future__ import annotations

import struct
from typing import Any


def _write_length(output: bytearray, length: int, inline: int, extended: int) -> None:
    if length <= 32:
        output.append(inline + length)
    elif length <= 0xFF:
        output.extend((extended, length))
    elif length <= 0xFFFF:
        output.append(extended + 1)
        output.extend(length.to_bytes(2, "little"))
    elif length <= 0xFFFFFFFF:
        output.append(extended + 2)
        output.extend(length.to_bytes(4, "little"))
    else:
        output.append(extended + 3)
        output.extend(length.to_bytes(8, "little"))


def encode(value: Any) -> bytes:
    output = bytearray()

    def append(item: Any) -> None:
        if item is True:
            output.append(0x01)
        elif item is False:
            output.append(0x02)
        elif item is None:
            output.append(0x04)
        elif isinstance(item, int):
            if 0 <= item <= 39:
                output.append(item + 8)
            elif 0 <= item <= 0xFF:
                output.extend((0x30, item))
            elif 0 <= item <= 0xFFFF:
                output.append(0x31)
                output.extend(item.to_bytes(2, "little"))
            elif 0 <= item <= 0xFFFFFFFF:
                output.append(0x32)
                output.extend(item.to_bytes(4, "little"))
            elif 0 <= item <= 0xFFFFFFFFFFFFFFFF:
                output.append(0x33)
                output.extend(item.to_bytes(8, "little"))
            else:
                raise ValueError("OPACK integer is outside unsigned 64-bit range")
        elif isinstance(item, float):
            output.append(0x36)
            output.extend(struct.pack("<d", item))
        elif isinstance(item, str):
            encoded = item.encode("utf-8")
            _write_length(output, len(encoded), 0x40, 0x61)
            output.extend(encoded)
        elif isinstance(item, (bytes, bytearray)):
            raw = bytes(item)
            _write_length(output, len(raw), 0x70, 0x91)
            output.extend(raw)
        elif isinstance(item, list):
            output.append(0xDF if len(item) >= 15 else 0xD0 + len(item))
            for member in item:
                append(member)
            if len(item) >= 15:
                output.append(0x03)
        elif isinstance(item, dict):
            output.append(0xEF if len(item) >= 15 else 0xE0 + len(item))
            for key, member in item.items():
                if not isinstance(key, str):
                    raise TypeError("OPACK dictionary keys must be strings")
                append(key)
                append(member)
            if len(item) >= 15:
                output.append(0x03)
        else:
            raise TypeError(f"Unsupported OPACK value: {type(item).__name__}")

    append(value)
    return bytes(output)


class _Decoder:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.offset = 0
        self.references: list[tuple[str, Any]] = []

    def take(self, amount: int) -> bytes:
        end = self.offset + amount
        if amount < 0 or end > len(self.payload):
            raise ValueError("Truncated OPACK value")
        chunk = self.payload[self.offset:end]
        self.offset = end
        return chunk

    def remember(self, kind: str, value: Any) -> Any:
        entry = (kind, value)
        if entry not in self.references:
            self.references.append(entry)
        return value

    def length(self, tag: int, inline: int, extended: int) -> int:
        if tag <= inline + 32:
            return tag - inline
        size = tag - extended + 1
        if size not in (1, 2, 4, 8):
            raise ValueError(f"Invalid OPACK length marker: {tag:#x}")
        return int.from_bytes(self.take(size), "little")

    def value(self, depth: int = 0) -> Any:
        if depth > 32:
            raise ValueError("OPACK nesting is too deep")
        tag = self.take(1)[0]
        if tag == 0x01:
            return True
        if tag == 0x02:
            return False
        if tag == 0x04:
            return None
        if 0x08 <= tag <= 0x2F:
            return tag - 8
        if 0x30 <= tag <= 0x33:
            amount = 1 << (tag - 0x30)
            return self.remember("integer", int.from_bytes(self.take(amount), "little"))
        if tag == 0x35:
            return self.remember("float", struct.unpack("<f", self.take(4))[0])
        if tag == 0x36:
            return self.remember("float", struct.unpack("<d", self.take(8))[0])
        if 0x40 <= tag <= 0x64:
            size = self.length(tag, 0x40, 0x61)
            try:
                value = self.take(size).decode("utf-8")
            except UnicodeDecodeError as error:
                raise ValueError("OPACK string is not UTF-8") from error
            return self.remember("string", value)
        if 0x70 <= tag <= 0x94:
            size = self.length(tag, 0x70, 0x91)
            return self.remember("data", self.take(size))
        if 0xA0 <= tag <= 0xC0:
            index = tag - 0xA0
            if index >= len(self.references):
                raise ValueError("OPACK back-reference is out of range")
            return self.references[index][1]
        if 0xC1 <= tag <= 0xC4:
            size = 1 << (tag - 0xC1)
            index = int.from_bytes(self.take(size), "little")
            if index >= len(self.references):
                raise ValueError("OPACK back-reference is out of range")
            return self.references[index][1]
        if 0xD0 <= tag <= 0xDF:
            count = tag - 0xD0
            values = []
            while count == 15:
                if self.offset >= len(self.payload):
                    raise ValueError("Unterminated OPACK array")
                if self.payload[self.offset] == 0x03:
                    self.offset += 1
                    break
                values.append(self.value(depth + 1))
            else:
                for _ in range(count):
                    values.append(self.value(depth + 1))
            return values
        if 0xE0 <= tag <= 0xEF:
            count = tag - 0xE0
            result: dict[str, Any] = {}
            items = 0
            while count == 15:
                if self.offset >= len(self.payload):
                    raise ValueError("Unterminated OPACK dictionary")
                if self.payload[self.offset] == 0x03:
                    self.offset += 1
                    break
                key = self.value(depth + 1)
                value = self.value(depth + 1)
                if not isinstance(key, str):
                    raise ValueError("OPACK dictionary key is not a string")
                result[key] = value
                items += 1
                if items > 4096:
                    raise ValueError("OPACK dictionary has too many entries")
            else:
                for _ in range(count):
                    key = self.value(depth + 1)
                    value = self.value(depth + 1)
                    if not isinstance(key, str):
                        raise ValueError("OPACK dictionary key is not a string")
                    result[key] = value
            return result
        raise ValueError(f"Unsupported OPACK marker: {tag:#x}")


def decode(payload: bytes) -> Any:
    if len(payload) > 1024 * 1024:
        raise ValueError("OPACK payload is too large")
    decoder = _Decoder(payload)
    result = decoder.value()
    if decoder.offset != len(payload):
        raise ValueError("Unexpected bytes after OPACK value")
    return result
