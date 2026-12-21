"""Validate the demo interchange format. Geometry uses integer micrometres."""
import json
from collections import defaultdict, deque
from decimal import Decimal, InvalidOperation
from itertools import combinations

from .pins import review_pins


class DesignError(ValueError):
    pass


def decimal_value(token):
    # Check before binary conversion can round a tiny nonzero coordinate to zero.
    try:
        value = Decimal(token)
        if abs(value.adjusted()) <= 12 and value == value.quantize(Decimal("0.001")):
            return float(value)
    except InvalidOperation:
        pass
    raise DesignError("Use bounded numbers with at most three decimal places.")


def unique_fields(pairs):
    result = dict(pairs)
    if len(pairs) != len(result):
        raise DesignError("Duplicate JSON property. Use each field once.")
    return result


def fields(value, path, required, optional=""):
    if not isinstance(value, dict):
        raise DesignError(f"{path} must be an object.")
    for key in required.split():
        if key not in value:
            raise DesignError(f"{path}.{key} is required.")
    for key in value:
        if key not in required.split() + optional.split():
            raise DesignError(f"{path} has an unknown field: {key[:60]!r}.")


def label(value, path, choices=None):
    if not isinstance(value, str) or not 1 <= len(value) <= 80 or not value.isprintable() or value != value.strip():
        raise DesignError(f"{path} needs 1–80 printable characters without outer spaces.")
    if choices and value not in choices:
        raise DesignError(f"{path} must be one of {', '.join(choices)}.")


def number(value, path, low=0, high=10000, integer=False):
    if type(value) not in (int, float) or not low <= value <= high:
        raise DesignError(f"{path} must be a number from {low} to {high}.")
    if integer and type(value) is not int:
        raise DesignError(f"{path} must be an integer.")
    return round(value * 1000)


def items(value, path, limit, minimum=0):
    if not isinstance(value, list) or not minimum <= len(value) <= limit:
        raise DesignError(f"{path} must be an array with {minimum}–{limit} entries.")
    for index, item in enumerate(value):
        yield item, f"{path}[{index}]"


def identify(item, path, seen):
    key = item["id"]
    label(key, path + ".id")
    if key in seen:
        raise DesignError(f"{path}.id duplicates {key}.")
    seen.add(key)


def check_terminals(entries, path, bounds, *, ports=False):
    left, top, right, bottom = bounds
    seen, points = set(), set()
    for pin, p in items(entries, path, 256, 1):
        fields(pin, p, "id net point", "" if ports else "power")
        identify(pin, p, seen)
        label(pin["net"], p + ".net")
        if "power" in pin:
            label(pin["power"], p + ".power", ("input", "output"))
            if pin["net"] != "PWR":
                raise DesignError(f"{p}.power requires the PWR net.")
        point = pin["point"]
        if not isinstance(point, list) or len(point) != 2:
            raise DesignError(f"{p}.point must be [x, y].")
        x = number(point[0], p + ".point[0]")
        y = number(point[1], p + ".point[1]")
        if not (left <= x <= right and top <= y <= bottom):
            raise DesignError(f"{p}.point is outside its bounds.")
        if (x, y) in points:
            raise DesignError(f"{p}.point duplicates another terminal.")
        points.add((x, y))


def check_parts(candidate, path, width, height):
    boxes = {}
    sides = {}
    seen = set()
    for part, p in items(candidate["components"], path + ".components", 200):
        fields(part, p, "id type x y width height", "rotation side critical pins")
        if type(part.get("critical", False)) is not bool:
            raise DesignError(f"{p}.critical must be a boolean.")
        identify(part, p, seen)
        label(part["type"], p + ".type")
        side = part.get("side", "top")
        label(side, p + ".side", ("top", "bottom"))
        sides[part["id"]] = side
        x = number(part["x"], p + ".x")
        y = number(part["y"], p + ".y")
        w = number(part["width"], p + ".width", 0.001)
        h = number(part["height"], p + ".height", 0.001)
        angle = part.setdefault("rotation", 0)
        if type(angle) is not int or angle not in (0, 90, 180, 270):
            raise DesignError(f"{p}.rotation must be 0, 90, 180 or 270.")
        if angle in (90, 270):
            w, h = h, w
        if x + w > width or y + h > height:
            raise DesignError(f"{p} ({part['id']}) extends outside the board.")
        boxes[part["id"]] = x, y, x + w, y + h
        if "pins" in part:
            check_terminals(part["pins"], p + ".pins", boxes[part["id"]])

    overlaps = []
    for (a, (x, y, r, b)), (c, (u, v, s, t)) in combinations(boxes.items(), 2):
        if sides[a] == sides[c] and x < s and u < r and y < t and v < b:
            if len(overlaps) >= 200:
                raise DesignError(f"{path} exceeds 200 overlapping pairs. Check placement.")
            overlaps.append([a, c])
    candidate["overlaps"] = overlaps
    return boxes


def check_ground(candidate, path, ground, boxes):
    critical = [part for part in candidate["components"] if part.get("critical")]
    if not critical:
        return 0
    if not ground or ground["reference"] not in boxes:
        raise DesignError(f"{path} needs a board.ground reference component.")
    reference = ground["reference"]
    if any(part["id"] == reference for part in critical):
        raise DesignError(f"{path} cannot use a critical component as its own ground reference.")

    # Only explicit GND vertices join. A footprint crossing is not a pad.
    edges = defaultdict(list)
    pads = defaultdict(list)
    locations = {}
    owners = {}
    for i, trace in enumerate(candidate["traces"]):
        if trace["net"] != "GND" or trace["layer"] != ground["layer"]:
            continue
        previous = None
        for j, point in enumerate(trace["points"]):
            vertex = tuple(point)
            owner = trace["owners"][j] if "owners" in trace else None
            if vertex in owners and owners[vertex] != owner:
                raise DesignError(f"{path}.traces[{i}] has inconsistent GND pad ownership.")
            owners[vertex] = owner
            locations[vertex] = [i, j]
            if owner is not None:
                pads[owner].append(vertex)
            if previous is not None:
                edges[previous].append(vertex)
                edges[vertex].append(previous)
            previous = vertex

    # Store a single tree toward the reference. Point indices follow live edits
    # and keep shared routes linear in the number of trace points.
    queue = deque(dict.fromkeys(pads[reference]))
    indices = {vertex: i for i, vertex in enumerate(queue)}
    tree = [[*locations[v], None] for v in indices]
    while queue:
        vertex = queue.popleft()
        for neighbor in edges[vertex]:
            if neighbor not in indices:
                indices[neighbor] = len(tree)
                tree.append([*locations[neighbor], indices[vertex]])
                queue.append(neighbor)
    candidate["groundTree"] = tree
    missing = 0
    for part in critical:
        part["groundNode"] = min((indices[v] for v in pads[part["id"]] if v in indices), default=None)
        if part["groundNode"] is None:
            missing += 1
    return missing


def review_graph(candidate):
    """Describe validated schematic contacts, including shared vertices on one layer."""
    pads, wires = review_pins(candidate)
    pin_names = {(pad["owner"], *pad["point"]): pad["id"] for pad in pads}
    nets = {}
    contacts = defaultdict(dict)
    vertices = defaultdict(list)
    for trace in candidate["traces"]:
        name = trace["net"]
        net = nets.setdefault(name, {"name": name, "markers": []})
        owners = trace.get("owners")
        for index, point in enumerate(trace["points"]):
            owner = owners[index] if owners else None
            endpoint = owners is not None and index in (0, len(trace["points"]) - 1)
            vertices[name, trace["layer"], *point].append((owner, endpoint))
            if owner is not None:
                pin = pin_names[owner, *point]
                contacts[name][owner, pin] = None
                net["markers"].append({"kind": "pin", "point": point, "owner": owner, "label": pin})

    port_points = {(port["net"], *port["point"]) for port in candidate.get("ports", [])}
    # A pad already marks its vertex. Draw each other junction only once.
    for (name, _, x, y), entries in vertices.items():
        if any(owner is not None for owner, _ in entries):
            continue
        if len(entries) > 1:
            kind = "junction"
        elif entries[0][1] and ("ports" not in candidate or (name, x, y) in port_points):
            kind = "port"
        else:
            continue
        nets[name]["markers"].append({"kind": kind, "point": [x, y]})
    for name, net in nets.items():
        net["contacts"] = list(contacts[name])

    issues = [{"severity": "error", "message": f"{a} overlaps {b}."}
              for a, b in candidate["overlaps"]]
    for part in candidate["components"]:
        if part.get("critical") and part["groundNode"] is None:
            issues.append({"severity": "error", "message": f"{part['id']} has no ground path."})
    for pad in pads:
        if pad["errors"]:
            issues.append({"severity": "error", "owner": pad["owner"], "pin": pad["id"],
                           "message": " ".join(pad["errors"])})
    issues.extend(candidate["violations"])
    return {"nets": list(nets.values()), "issues": issues, "pads": pads, "wires": wires,
            "warnings": sum(issue["severity"] == "warning" for issue in issues)}


def review(source, reject_constant, *, graph=False):
    data = json.loads(source, object_pairs_hook=unique_fields,
                      parse_constant=reject_constant, parse_float=decimal_value)
    fields(data, "design", "board candidates")
    board = data["board"]
    fields(board, "board", "name width height units", "ground")
    if "ground" in board:
        fields(board["ground"], "board.ground", "layer reference")
        label(board["ground"]["layer"], "board.ground.layer", ("top", "bottom"))
        label(board["ground"]["reference"], "board.ground.reference")
    label(board["name"], "board.name")
    label(board["units"], "board.units", ("mm",))
    width = number(board["width"], "board.width", 1)
    height = number(board["height"], "board.height", 1)

    seen = set()
    remaining = 20000
    for candidate, path in items(data["candidates"], "candidates", 12, 1):
        fields(candidate, path, "id routingCompletion viaCount traceLength components traces violations", "ports")
        if "ports" in candidate:
            check_terminals(candidate["ports"], path + ".ports", (0, 0, width, height), ports=True)
        identify(candidate, path, seen)
        if candidate["routingCompletion"] is not None:
            number(candidate["routingCompletion"], path + ".routingCompletion", high=100)
        number(candidate["viaCount"], path + ".viaCount", high=1000000, integer=True)
        number(candidate["traceLength"], path + ".traceLength", high=1000000)
        boxes = check_parts(candidate, path, width, height)
        for trace, p in items(candidate["traces"], path + ".traces", 500):
            fields(trace, p, "net layer points", "owners pins")
            label(trace["net"], p + ".net")
            label(trace["layer"], p + ".layer", ("top", "bottom"))
            owners = trace.get("owners", [])
            if "owners" in trace and (not isinstance(owners, list) or not isinstance(trace["points"], list)
                                       or len(owners) != len(trace["points"])):
                raise DesignError(f"{p}.owners needs one part ID or null per point.")
            if "pins" in trace:
                pins = trace["pins"]
                if not owners or not isinstance(pins, list) or len(pins) != len(owners):
                    raise DesignError(f"{p}.pins needs one label or null per declared owner entry.")
                for j, pin in enumerate(pins):
                    if pin is not None:
                        label(pin, f"{p}.pins[{j}]")
                        if owners[j] is None:
                            raise DesignError(f"{p}.pins[{j}] needs a component owner.")
            for index, (point, q) in enumerate(items(trace["points"], p + ".points", 1000, 2)):
                remaining -= 1
                if remaining < 0:
                    raise DesignError("Design exceeds 20,000 trace points.")
                if not isinstance(point, list) or len(point) != 2:
                    raise DesignError(f"{q} must be [x, y].")
                x = number(point[0], q + "[0]", high=board["width"])
                y = number(point[1], q + "[1]", high=board["height"])
                if owners and owners[index] is not None:
                    owner = owners[index]
                    if not isinstance(owner, str) or owner not in boxes:
                        raise DesignError(f"{q} has an unknown component.")
                    left, top, right, bottom = boxes[owner]
                    if not (left <= x <= right and top <= y <= bottom):
                        raise DesignError(f"{q} lies outside its component.")
        for issue, p in items(candidate["violations"], path + ".violations", 100):
            fields(issue, p, "type severity message")
            label(issue["type"], p + ".type")
            label(issue["severity"], p + ".severity", ("error", "warning"))
            label(issue["message"], p + ".message")
        ground_errors = check_ground(candidate, path, board.get("ground"), boxes)
        candidate["errors"] = ground_errors + len(candidate["overlaps"]) + sum(
            issue["severity"] == "error" for issue in candidate["violations"]
        )
        if graph:
            candidate["graph"] = review_graph(candidate)
            candidate["errors"] = len(candidate["graph"]["issues"]) - candidate["graph"]["warnings"]
    data["candidates"].sort(key=lambda c: (
        bool(c["errors"]), -c["routingCompletion"] if c["routingCompletion"] is not None else 1, c["errors"],
        c["viaCount"], c["traceLength"], c["id"]
    ))
    return data
