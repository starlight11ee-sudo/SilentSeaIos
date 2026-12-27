"""TLV8 encoder and decoder used by Apple's pairing messages."""

from collections.abc import Iterable


def encode(items: Iterable[tuple[int, bytes]]) -> bytes:
    """Encode TLV8 fields, splitting values into 255-byte chunks."""
    output = bytearray()
    for tag, value in items:
        if not 0 <= tag <= 255:
            raise ValueError("TLV8 tag must be between 0 and 255")
        if not isinstance(value, bytes):
            raise TypeError("TLV8 values must be bytes")
        if not value:
            output.extend((tag, 0))
            continue
        for offset in range(0, len(value), 255):
            chunk = value[offset : offset + 255]
            output.extend((tag, len(chunk)))
            output.extend(chunk)
    return bytes(output)


def decode(data: bytes) -> dict[int, bytes]:
    """Decode TLV8 and join adjacent fragments with the same tag."""
    fields: dict[int, bytes] = {}
    previous_tag: int | None = None
    offset = 0
    while offset < len(data):
        if len(data) - offset < 2:
            raise ValueError("Truncated TLV8 header")
        tag, length = data[offset], data[offset + 1]
        offset += 2
        end = offset + length
        if end > len(data):
            raise ValueError("Truncated TLV8 value")
        if tag in fields and tag != previous_tag:
            raise ValueError(f"Repeated non-adjacent TLV8 tag: {tag}")
        fields[tag] = fields.get(tag, b"") + data[offset:end]
        previous_tag = tag
        offset = end
    return fields
