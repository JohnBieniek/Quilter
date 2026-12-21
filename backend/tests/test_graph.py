import unittest

from server import create_app


class GraphTests(unittest.TestCase):
    def test_pin_labels_match_declared_contacts(self):
        client = create_app().test_client()
        part = dict(id="Connector", type="Port", x=1, y=1, width=2, height=2)
        trace = dict(net="Link", layer="top", points=[[3, 2], [5, 2]],
                     owners=["Connector", None], pins=["U1.1", None])
        layout = dict(id="A", components=[part], routingCompletion=None,
                      viaCount=0, traceLength=2, traces=[trace], violations=[])
        design = dict(board=dict(name="Link", width=8, height=8, units="mm"), candidates=[layout])

        def submit():
            return client.post("/api/demo", headers={"X-Quilter-Upload": "1"}, json=design)

        self.assertEqual(submit().json["candidates"][0]["traces"], [trace])
        for pins in [None, ["U1.1"], [1, None], ["", None], [None, "U2.1"], ["x" * 81, None]]:
            with self.subTest(pins=pins):
                trace["pins"] = pins
                self.assertEqual(submit().status_code, 400)
        trace["pins"] = ["U1.1", None]
        del trace["owners"]
        self.assertEqual(submit().status_code, 400)

    def test_graph_review_is_scoped_to_candidate_net_and_layer(self):
        client = create_app().test_client()
        headers = {"X-Quilter-Upload": "1"}
        part = dict(id="U1", type="IC", x=1, y=1, width=2, height=2, critical=True)
        ref = dict(id="J1", type="Port", x=6, y=1, width=2, height=2)
        branch = dict(net="GND", layer="bottom", points=[[3, 2], [5, 2]],
                      owners=["U1", None], pins=["VSS", None])
        trunk = dict(net="GND", layer="bottom", points=[[5, 2], [6, 2]], owners=[None, "J1"])
        other = dict(net="GND", layer="top", points=[[5, 2], [5, 4]], owners=[None, None])
        signal = dict(other, net="DATA", layer="bottom")
        warning = dict(type="routing", severity="warning", message="Check routing")
        layout = dict(id="A", components=[part, ref], routingCompletion=None, viaCount=0,
                      traceLength=7, traces=[branch, trunk, other, signal], violations=[])
        board = dict(name="Example", width=10, height=5, units="mm",
                     ground=dict(layer="bottom", reference="J1"))
        design = dict(board=board, candidates=[layout, dict(layout, id="B", traces=[branch],
                                                          violations=[warning])])
        plain = client.post("/api/demo", headers=headers, json=design)
        self.assertNotIn("graph", plain.json["candidates"][0])
        response = client.post("/api/demo?view=graph", headers=headers, json=design)
        self.assertEqual(response.status_code, 200)
        a, b = response.json["candidates"]
        ground, data = a["graph"]["nets"]
        self.assertEqual([ground["name"], data["name"]], ["GND", "DATA"])
        self.assertEqual(ground["contacts"], [["U1", "VSS"], ["J1", "GND"]])
        self.assertEqual([m["kind"] for m in ground["markers"]],
                         ["pin", "pin", "junction", "port", "port"])
        self.assertEqual([m["kind"] for m in data["markers"]], ["port", "port"])
        self.assertEqual(a["graph"]["issues"], [])
        self.assertEqual(b["graph"]["warnings"], 1)
        self.assertEqual(b["graph"]["issues"], [
            {"severity": "error", "message": "U1 has no ground path."}, warning])
        layout["graph"] = {"issues": []}
        self.assertEqual(client.post("/api/demo?view=graph", headers=headers, json=design).status_code, 400)
