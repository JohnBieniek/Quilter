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
