"""mitmproxy addon: capture API traffic and replace matching future responses."""

import asyncio
import json
import os
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from mitmproxy import http


ROOT = Path(__file__).resolve().parent
RULES_FILE = ROOT / "rules.json"
CAPTURE_FILE = ROOT / "captures.jsonl"
CAPTURE_CONFIG = ROOT / "capture.json"
STAGE_COMMANDS_FILE = ROOT / "stage_commands.jsonl"
STAGE_STATUS_FILE = ROOT / "stage_status.json"
MAX_BODY = 16_384
MAX_CAPTURES = 1000
MAX_FILE_BYTES = 25_000_000
_cache = {"rules_mtime": None, "rules": [], "capture_mtime": None, "capture": {}}
_sequences = {}
_manual_sequences = {}
_stage_command_offset = STAGE_COMMANDS_FILE.stat().st_size if STAGE_COMMANDS_FILE.exists() else 0


def read_config(path, mtime_key, value_key, fallback):
    try:
        mtime = path.stat().st_mtime_ns
        if mtime != _cache[mtime_key]:
            _cache[value_key] = json.loads(path.read_text(encoding="utf-8"))
            _cache[mtime_key] = mtime
    except (OSError, ValueError, TypeError):
        _cache[mtime_key] = None
        _cache[value_key] = fallback
    return _cache[value_key]


def matches(rule, flow):
    if not rule.get("enabled", True):
        return False
    method = rule.get("method", "ANY").upper()
    if method != "ANY" and method != flow.request.method.upper():
        return False
    target = rule.get("url", "")
    if not target:
        return False
    actual = flow.request.pretty_url
    mode = rule.get("match", "exact")
    return (actual == target if mode == "exact" else
            (actual.startswith(target) and
             urlsplit(actual).scheme.lower() == urlsplit(target).scheme.lower() and
             urlsplit(actual).netloc.lower() == urlsplit(target).netloc.lower()) if mode == "prefix" else
            urlsplit(actual).path == target if mode == "path" else False)


def request(flow: http.HTTPFlow) -> None:
    rules = read_config(RULES_FILE, "rules_mtime", "rules", {"rules": []}).get("rules", [])
    for rule in rules:
        if not matches(rule, flow):
            continue
        flow.metadata["response_studio_rule"] = {"id": rule.get("id"), "name": rule.get("name", "")}
        flow.metadata["response_studio_timing"] = {
            "delay_ms": rule.get("delay_ms", 0),
            "timing_mode": rule.get("timing_mode", "timed"),
            "sequence_group": rule.get("sequence_group", ""),
            "sequence_order": rule.get("sequence_order", 0),
            "rule_id": rule.get("id"),
        }
        if rule.get("action", "respond") == "block":
            flow.kill()
            break
        if rule.get("action", "respond") == "respond":
            flow.response = http.Response.make(
                int(rule.get("status", 200)),
                rule.get("body", "").encode("utf-8"),
                dict(rule.get("headers", {})),
            )
        break  # First matching rule wins.
    config = read_config(CAPTURE_CONFIG, "capture_mtime", "capture", {})
    flow.metadata["response_studio_capture"] = should_capture(flow, config)
    if flow.metadata["response_studio_capture"]:
        append_capture(capture_record(flow))


def body_preview(message):
    content = message.raw_content or b""
    if not content:
        return {"text": "", "truncated": False, "binary": False}
    preview = content[:MAX_BODY]
    try:
        text = preview.decode("utf-8")
        binary = "\x00" in text
    except UnicodeDecodeError:
        text, binary = "[Binary body omitted]", True
    return {"text": text if not binary else "[Binary body omitted]",
            "truncated": len(content) > MAX_BODY, "binary": binary}


def is_fetch_xhr(flow):
    headers = flow.request.headers
    if headers.get("x-requested-with", "").lower() == "xmlhttprequest":
        return True
    return (headers.get("sec-fetch-dest", "").lower() == "empty" and
            headers.get("sec-fetch-mode", "").lower() in ("cors", "same-origin", "no-cors"))


def should_capture(flow, config):
    url = flow.request.pretty_url
    target = config.get("url_contains", "").lower()
    locations = (url, flow.request.headers.get("referer", ""), flow.request.headers.get("origin", ""))
    if not any(target in location.lower() for location in locations):
        return False
    if config.get("method", "ANY") != "ANY" and flow.request.method.upper() != config["method"]:
        return False
    if config.get("request_type", "fetch_xhr") == "fetch_xhr" and not is_fetch_xhr(flow):
        return False
    return True


def capture_record(flow):
    response_data = ({"status": flow.response.status_code,
                      "headers": dict(flow.response.headers), "body": body_preview(flow.response)}
                     if flow.response else
                     {"status": "Pending", "headers": {}, "body": {"text": "", "truncated": False, "binary": False}})
    if flow.error and not flow.response:
        response_data["status"] = "Error"
        response_data["body"]["text"] = str(flow.error)[:MAX_BODY]
    return {
        "id": flow.id,
        "time": datetime.now(timezone.utc).isoformat(),
        "method": flow.request.method,
        "url": flow.request.pretty_url,
        "type": "fetch_xhr" if is_fetch_xhr(flow) else "other",
        "overridden_by": flow.metadata.get("response_studio_rule"),
        "request": {"headers": dict(flow.request.headers), "body": body_preview(flow.request)},
        "response": response_data,
    }


def append_capture(record):
    try:
        with CAPTURE_FILE.open("a", encoding="utf-8") as out:
            out.write(json.dumps(record, ensure_ascii=False) + "\n")
        if CAPTURE_FILE.stat().st_size > MAX_FILE_BYTES:
            with CAPTURE_FILE.open("r", encoding="utf-8") as source:
                lines = deque(source, maxlen=MAX_CAPTURES)
            total = sum(len(line.encode("utf-8")) for line in lines)
            while lines and total > MAX_FILE_BYTES // 2:
                total -= len(lines.popleft().encode("utf-8"))
            CAPTURE_FILE.write_text("".join(lines), encoding="utf-8")
    except OSError:
        pass


def release_next(group, state):
    if _sequences.get(group) is not state:
        return
    order = state["orders"][state["next"]]
    queue = state["pending"][order]
    while queue and queue[0].cancelled():
        queue.popleft()
    if not queue:
        return
    future = queue.popleft()
    future.set_result(None)
    asyncio.get_running_loop().call_later(0.05, advance_sequence, group, state)


def advance_sequence(group, state):
    if _sequences.get(group) is state:
        state["next"] = (state["next"] + 1) % len(state["orders"])
        release_next(group, state)


async def wait_for_sequence(group, order):
    loop = asyncio.get_running_loop()
    future = loop.create_future()
    while True:
        rules = read_config(RULES_FILE, "rules_mtime", "rules", {"rules": []}).get("rules", [])
        members = sorted((int(rule.get("sequence_order", 0)), str(rule.get("id", "")))
                         for rule in rules if rule.get("enabled", True)
                         and rule.get("action", "respond") != "block"
                         and rule.get("sequence_group", "") == group)
        signature = tuple(members)
        state = _sequences.get(group)
        if state is None or state["signature"] != signature:
            if state:
                for queue in state["pending"].values():
                    for pending in queue:
                        if not pending.done():
                            pending.set_result(None)
            state = {"signature": signature, "orders": [position for position, _ in members],
                     "next": 0, "pending": defaultdict(deque)}
            _sequences[group] = state
        if order not in state["orders"]:
            return
        state["pending"][order].append(future)
        release_next(group, state)
        break
    try:
        while not future.done():
            try:
                await asyncio.wait_for(asyncio.shield(future), 0.5)
            except asyncio.TimeoutError:
                current = read_config(RULES_FILE, "rules_mtime", "rules", {"rules": []}).get("rules", [])
                current_members = tuple(sorted((int(rule.get("sequence_order", 0)), str(rule.get("id", "")))
                                               for rule in current if rule.get("enabled", True)
                                               and rule.get("action", "respond") != "block"
                                               and rule.get("sequence_group", "") == group))
                if current_members != state["signature"]:
                    future.set_result(None)
        await future
    finally:
        if not future.done():
            future.cancel()


def manual_group(rule):
    name = rule.get("sequence_group", "")
    return "named:" + name if name else "single:" + str(rule.get("id", ""))


def write_stage_status():
    groups = []
    for group, state in _manual_sequences.items():
        if not state["orders"]:
            continue
        next_position = state["orders"][state["next"]]
        groups.append({"group": group, "name": state["name"], "next_position": next_position,
                       "positions": state["orders"],
                       "pending_count": sum(len(queue) for queue in state["pending"].values()),
                       "ready_count": len(state["pending"][next_position])})
    temp = STAGE_STATUS_FILE.with_suffix(".tmp")
    try:
        temp.write_text(json.dumps({"groups": groups}), encoding="utf-8")
        os.replace(temp, STAGE_STATUS_FILE)
    except OSError:
        pass


def sync_manual_sequence(group, rules):
    members = sorted((int(rule.get("sequence_order", 0)) if rule.get("sequence_group") else 1,
                      str(rule.get("id", "")), rule.get("name", ""))
                     for rule in rules if rule.get("enabled", True)
                     and rule.get("action", "respond") != "block"
                     and rule.get("timing_mode", "timed") == "manual"
                     and manual_group(rule) == group)
    signature = tuple((position, rule_id) for position, rule_id, _ in members)
    state = _manual_sequences.get(group)
    if state is None or state["signature"] != signature:
        if state:
            for queue in state["pending"].values():
                for future in queue:
                    if not future.done():
                        future.set_result(None)
        name = group.removeprefix("named:") if group.startswith("named:") else (members[0][2] if members else group)
        state = {"signature": signature, "name": name, "orders": [item[0] for item in members],
                 "next": 0, "pending": defaultdict(deque)}
        _manual_sequences[group] = state
        write_stage_status()
    return state


def poll_stage_commands():
    global _stage_command_offset
    try:
        with STAGE_COMMANDS_FILE.open("r", encoding="utf-8") as source:
            if source.seek(0, 2) < _stage_command_offset:
                _stage_command_offset = 0
            source.seek(_stage_command_offset)
            commands = source.readlines()
            _stage_command_offset = source.tell()
    except OSError:
        return
    for line in commands:
        try:
            command = json.loads(line)
            state = _manual_sequences.get(command["group"])
            if not state or not state["orders"] or state["orders"][state["next"]] != command["position"]:
                continue
            queue = state["pending"][command["position"]]
            while queue:
                future = queue.popleft()
                if not future.done():
                    future.set_result(None)
            state["next"] = (state["next"] + 1) % len(state["orders"])
            write_stage_status()
        except (ValueError, KeyError, TypeError):
            continue


async def wait_for_manual_stage(timing):
    group = ("named:" + timing["sequence_group"] if timing.get("sequence_group")
             else "single:" + str(timing.get("rule_id", "")))
    order = int(timing.get("sequence_order", 0)) if timing.get("sequence_group") else 1
    rules = read_config(RULES_FILE, "rules_mtime", "rules", {"rules": []}).get("rules", [])
    state = sync_manual_sequence(group, rules)
    if order not in state["orders"]:
        return
    future = asyncio.get_running_loop().create_future()
    state["pending"][order].append(future)
    write_stage_status()
    try:
        while not future.done():
            try:
                await asyncio.wait_for(asyncio.shield(future), 0.1)
            except asyncio.TimeoutError:
                poll_stage_commands()
                current = read_config(RULES_FILE, "rules_mtime", "rules", {"rules": []}).get("rules", [])
                sync_manual_sequence(group, current)
        await future
    finally:
        if not future.done():
            future.cancel()
            state["pending"][order].remove(future)
        write_stage_status()


async def response(flow: http.HTTPFlow) -> None:
    timing = flow.metadata.get("response_studio_timing", {})
    if flow.response and timing:
        delay_ms = int(timing.get("delay_ms", 0))
        if delay_ms:
            await asyncio.sleep(delay_ms / 1000)
        if timing.get("timing_mode") == "manual":
            await wait_for_manual_stage(timing)
        elif timing.get("sequence_group"):
            await wait_for_sequence(timing["sequence_group"], int(timing["sequence_order"]))
    if flow.metadata.get("response_studio_capture"):
        append_capture(capture_record(flow))


def error(flow: http.HTTPFlow) -> None:
    if flow.metadata.get("response_studio_capture"):
        append_capture(capture_record(flow))
