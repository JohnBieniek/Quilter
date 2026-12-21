import unittest

from server import create_app


class PinTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app().test_client()
        self.a = dict(id="A", type="IC", x=2, y=1, width=2, height=4, pins=[
            dict(id="IN", net="PWR", power="input", point=[2, 2]),
            dict(id="OUT", net="PWR", power="output", point=[4, 2]),
            dict(id="S", net="SENS", point=[4, 4]),
        ])
        b = dict(id="B", type="Sensor", x=6, y=1, width=2, height=4, pins=[
            dict(id="IN", net="PWR", power="input", point=[6, 2]),
            dict(id="S", net="SENS", point=[6, 4]),
        ])
        self.traces = [
            dict(net="PWR", layer="top", points=[[0, 2], [2, 2]], owners=[None, "A"]),
            dict(net="PWR", layer="top", points=[[4, 2], [6, 2]], owners=["A", "B"]),
            dict(net="SENS", layer="top", points=[[4, 4], [5, 4]], owners=["A", None]),
            dict(net="SENS", layer="top", points=[[5, 4], [6, 4]], owners=[None, "B"]),
        ]
        self.layout = dict(id="A", components=[self.a, b], routingCompletion=None, viaCount=0,
                           traceLength=6, traces=self.traces, violations=[],
                           ports=[dict(id="Supply", net="PWR", point=[0, 2])])
        self.design = dict(board=dict(name="Pin test", width=10, height=6, units="mm"),
                           candidates=[self.layout])

    def post(self):
        return self.client.post("/api/demo?view=graph", headers={"X-Quilter-Upload": "1"},
                                json=self.design)

    def review(self):
        response = self.post()
        self.assertEqual(response.status_code, 200, response.json.get("error"))
        result = response.json["candidates"][0]
        graph = result["graph"]
        self.assertEqual(len(graph["issues"]), result["errors"])
        return graph

    def test_distinct_power_contacts_and_branched_signal(self):
        graph = self.review()
        self.assertEqual(graph["issues"], [])
        self.assertEqual(len(graph["pads"]), 5)
        self.assertEqual(graph["wires"][0]["terminals"], [[None, "Supply"], ["A", "IN"]])
        self.assertEqual(graph["wires"][1]["terminals"], [["A", "OUT"], ["B", "IN"]])
        self.assertEqual(graph["wires"][2]["terminals"], [["A", "S"], ["B", "S"]])

    def test_missing_supply_propagates_downstream(self):
        self.traces.pop(0)
        graph = self.review()
        self.assertEqual(graph["pads"][0]["wires"], [])
        self.assertEqual([issue["owner"] for issue in graph["issues"]], ["A", "B"])
        for issue in graph["issues"]:
            self.assertIn("Unpowered", issue["message"])

    def test_wrong_net_and_missing_pin(self):
        self.traces.pop()
        self.traces[-1]["net"] = "PWR"
        graph = self.review()
        self.assertIn("Expected SENS, found PWR", graph["issues"][0]["message"])
        self.assertIn("Missing SENS", graph["issues"][1]["message"])

    def test_layers_and_mismatched_pad(self):
        self.traces[-1]["layer"] = "bottom"
        self.assertEqual(len(self.review()["issues"]), 2)
        self.traces[-1]["layer"] = "top"
        self.traces[-1]["pins"] = [None, "IN"]
        self.assertIn("instead of S", self.review()["issues"][0]["message"])
        del self.traces[-1]["pins"]
        self.traces[-1]["points"][-1] = [6, 4.001]
        self.assertIn("Missing SENS", self.review()["issues"][0]["message"])

    def test_bad_definitions(self):
        pin = self.a["pins"][0]
        for change in [dict(point=[0, 2]), dict(point=[4, 2]), dict(id="S"),
                       dict(net="SENS"), dict(power="unknown"), dict(point=[True, 2])]:
            with self.subTest(change=change):
                self.a["pins"][0] = dict(pin, **change)
                self.assertEqual(self.post().status_code, 400)
