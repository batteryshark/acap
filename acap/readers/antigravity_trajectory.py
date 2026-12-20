"""Decode visible fields of Antigravity's format-0 Step protobufs."""
import json


def varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data) or (shift == 63 and data[pos] > 1):
            raise ValueError
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError


def fields(data):
    if not isinstance(data, bytes):
        raise ValueError
    result = {}
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        number, wire = tag >> 3, tag & 7
        if not 0 < number < 2**29:
            raise ValueError
        if wire == 0:
            value, pos = varint(data, pos)
        elif wire == 2:
            length, pos = varint(data, pos)
            value = data[pos:pos + length]
            pos += length
        elif wire in (1, 5):
            # No fixed-width fields in the projection.
            pos += 8 if wire == 1 else 4
            value = None
        else:
            raise ValueError
        if pos > len(data):
            raise ValueError
        result.setdefault(number, []).append(value)
    return result


def child(message, *path):
    for number in path:
        message = fields(message.get(number, [b""])[-1])
    return message


def text(message, number):
    return message.get(number, [b""])[-1].decode()


def integer(message, number):
    value = message.get(number, [0])[-1]
    if not isinstance(value, int):
        raise ValueError
    return value


def workspaces(data):
    blob = fields(data)
    roots = [text(fields(item), 1) for item in blob.get(1, ())]
    # Early CLI builds used field 7 for URIs. Later builds put IDs there.
    roots.extend(item.decode() for item in blob.get(7, ()) if b"://" in item)
    return roots


def call(message):
    args = text(message, 3)
    return {"call_id": text(message, 1), "name": text(message, 2),
            "input": json.loads(args) if args else {}}


def media(items):
    return [{"mime_type": text(item, 1), "uri": text(item, 5)}
            for item in map(fields, items)]


def decode(row):
    """Select content by type. Never serialize a whole message or provider metadata."""
    kind = row["step_type"]
    payload = fields(row["step_payload"])
    if payload.get(1, [kind])[-1] != kind:
        raise ValueError
    meta = fields(row["metadata"]) if row.get("metadata") else child(payload, 5)
    step = {}
    for field, key in ((1, "created"), (8, "completed")):
        stamp = child(meta, field)
        if stamp:
            step[key + "_ns"] = integer(stamp, 1) * 10**9 + integer(stamp, 2)
    match kind:
        case 14:
            user = child(payload, 19)
            items = list(map(fields, user.get(3, ())))
            step["text"] = text(user, 2) or "".join(text(i, 1) for i in items) or text(user, 1)
            step["media"] = media(user.get(9, ()))
        case 15:
            planner = child(payload, 20)
            # Field 14 is the opaque thought signature; field 3 is visible thinking.
            step["text"] = text(planner, 8) or text(planner, 1)
            thought = text(planner, 3)
            if thought:
                step["thinking"] = thought
            step["calls"] = [call(fields(item)) for item in planner.get(7, ())]
        case 17:
            error = child(payload, 24, 3)
            step["error"] = text(error, 1) or text(error, 2)
        case 23:
            step["text"] = text(child(payload, 30), 5)
        case 101:
            message = child(payload, 114)
            step["text"] = text(message, 1)
            step["message_kind"] = text(message, 3)
        case 132:
            # GENERIC is not by itself proof of a tool result.
            result = child(payload, 140, 2)
            error = fields(row["error_details"]) if row.get("error_details") else child(payload, 31)
            if not result and not error:
                raise ValueError
            step.update(call(child(meta, 4)))
            step["output"] = text(result, 1)
            step["error"] = text(error, 1) or text(error, 2)
            step["media"] = media(result.get(4, ()))
            if 147 in payload:
                request = child(payload, 147, 1, 21)
                answer = child(payload, 147, 2, 21)
                target = child(request, 1)
                step["permission"] = {"kind": text(target, 1),
                                      "target": text(target, 2) or text(request, 2),
                                      "code": integer(answer, 2),
                                      "rule": text(child(answer, 4), 1)}
        case _:
            raise ValueError
    return step
