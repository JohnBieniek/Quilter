import unittest

from server import create_app


class GroundTests(unittest.TestCase):
    def setUp(self):
        self.client = create_app().test_client()
        self.part = dict(id="U1", type="MCU", x=0, y=0, width=2, height=2, critical=True)
        reference = dict(id="J1", type="Power", x=8, y=0, width=2, height=2)
        self.branch = dict(net="GND", layer="bottom", points=[[1, 1], [5, 1]], owners=["U1", None])
        trunk = dict(net="GND", layer="bottom", points=[[9, 1], [5, 1]], owners=["J1", None])
        self.layout = dict(id="A", components=[self.part, reference], routingCompletion=100,
                           viaCount=0, traceLength=8, traces=[self.branch, trunk], violations=[])
        self.board = dict(name="Example", width=10, height=4, units="mm",
                          ground=dict(layer="bottom", reference="J1"))
        self.design = dict(board=self.board, candidates=[self.layout])

    def post(self):
        return self.client.post("/api/demo", headers={"X-Quilter-Upload": "1"}, json=self.design)

    def test_route_and_ranking(self):
        self.design["candidates"].append(dict(self.layout, id="B", traces=[self.branch]))
        self.layout["routingCompletion"] = 90
        connected, open_pad = self.post().json["candidates"]
        self.assertEqual((connected["id"], connected["errors"]), ("A", 0))
        node = connected["components"][0]["groundNode"]
        points = []
        while node is not None:
            trace, index, node = connected["groundTree"][node]
            points.append(connected["traces"][trace]["points"][index])
        self.assertEqual(points, [[1, 1], [5, 1], [9, 1]])
        self.assertEqual(open_pad["errors"], 1)
        self.assertIsNone(open_pad["components"][0]["groundNode"])

    def test_requires_matching_net_layer_junction_and_pad(self):
        for change in [dict(net="VIN"), dict(layer="top"), dict(owners=[None, None]),
                       dict(points=[[1, 1], [5.001, 1]])]:
            with self.subTest(change=change):
                self.layout["traces"][0] = dict(self.branch, **change)
                result = self.post().json["candidates"][0]
                self.assertEqual(result["errors"], 1)
                self.assertIsNone(result["components"][0]["groundNode"])

    def test_invalid_metadata(self):
        self.part["critical"] = 1
        self.assertEqual(self.post().status_code, 400)
        self.part["critical"] = True
        for reference in ["X", "U1"]:
            self.board["ground"]["reference"] = reference
            self.assertEqual(self.post().status_code, 400)
        del self.board["ground"]
        self.assertEqual(self.post().status_code, 400)
