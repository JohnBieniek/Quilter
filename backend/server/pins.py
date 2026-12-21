"""Review schematic pins using explicit trace vertices, pad owners and external ports."""
from collections import defaultdict, deque


def wire_groups(traces):
    # Trace indices sharing a vertex on the same net and layer form one wire.
    vertices = defaultdict(list)
    paths = []
    for i, trace in enumerate(traces):
        path = [(trace["net"], trace["layer"], *point) for point in trace["points"]]
        paths.append(path)
        for key in path:
            vertices[key].append(i)

    seen = set()
    for i in range(len(paths)):
        if i in seen:
            continue
        queue = [i]
        seen.add(i)
        for index in queue:
            for key in paths[index]:
                for other in vertices.pop(key, ()):
                    if other not in seen:
                        seen.add(other)
                        queue.append(other)
        yield queue


def review_pins(candidate):
    traces = candidate["traces"]
    ports = {tuple(p["point"]): p for p in candidate.get("ports", [])}
    declared = {part["id"] for part in candidate["components"] if "pins" in part}
    pads = {}
    for part in candidate["components"]:
        for pin in part.get("pins", []):
            pads[part["id"], *pin["point"]] = dict(pin, owner=part["id"], wires=[], errors=[])

    wires = []
    supplied = set()
    for indices in wire_groups(traces):
        first = traces[indices[0]]
        net = first["net"]
        wire = len(wires)
        terminals = {}
        for i in indices:
            trace = traces[i]
            owners, labels = trace.get("owners"), trace.get("pins")
            for j, point in enumerate(trace["points"]):
                owner = owners[j] if owners else None
                if owner is None:
                    port = ports.get(tuple(point))
                    if port and port["net"] == net:
                        terminals[None, port["id"]] = None
                        if net == "PWR":
                            supplied.add(wire)
                    continue
                key = (owner, *point)
                label = labels[j] if labels else None
                if key not in pads:
                    # Older uploads can show observed contacts without asserting requirements.
                    errors = ["Trace misses the declared pins."] if owner in declared else []
                    pads[key] = dict(owner=owner, point=point, id=label or net, net=None,
                                     wires=[], errors=errors)
                pad = pads[key]
                if not pad["wires"] or pad["wires"][-1] != wire:
                    pad["wires"].append(wire)
                terminals[owner, pad["id"]] = None
                if pad["net"]:
                    if net != pad["net"]:
                        pad["errors"].append(f"Expected {pad['net']}, found {net}.")
                    if label and label != pad["id"]:
                        pad["errors"].append(f"Trace names pin {label} instead of {pad['id']}.")
        wires.append(dict(net=net, layer=first["layer"], terminals=list(terminals)))

    # Power can pass from a component's input to its outputs. An isolated
    # group of PWR traces cannot power itself, even if it contains a cycle.
    inputs = defaultdict(set)
    outputs = defaultdict(set)
    for pad in pads.values():
        if not pad["net"]:
            continue
        if not pad["wires"]:
            pad["errors"].append(f"Missing {pad['net']} trace.")
        elif any(len(wires[i]["terminals"]) < 2 for i in pad["wires"]):
            pad["errors"].append("Trace ends without another pin or port.")
        if pad["errors"]:
            continue
        if pad.get("power") == "input":
            for i in pad["wires"]:
                inputs[i].add(pad["owner"])
        if pad.get("power") == "output":
            outputs[pad["owner"]].update(pad["wires"])

    queue = deque(supplied)
    while queue:
        for owner in inputs[queue.popleft()]:
            for index in outputs.pop(owner, ()):
                if index not in supplied:
                    supplied.add(index)
                    queue.append(index)

    for pad in pads.values():
        if pad.get("power") == "input" and (pad["errors"] or supplied.isdisjoint(pad["wires"])):
            pad["errors"].append("Unpowered. No valid path to a PWR source.")
        pad["errors"] = list(dict.fromkeys(pad["errors"]))
    return list(pads.values()), wires
