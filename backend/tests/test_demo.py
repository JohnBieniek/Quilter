import io
import json
import unittest

from server import create_app


class DemoTests(unittest.TestCase):
    def setUp(self):
        print("example console print")
        self.client = create_app().test_client()
        self.headers = {"X-Quilter-Upload": "1"}
        self.part = dict(id="U1", type="MCU", x=0, y=0, width=4, height=2)
        self.layout = dict(id="A", components=[self.part], routingCompletion=100,
                           viaCount=2, traceLength=10, traces=[], violations=[])
        self.design = dict(board=dict(name="Demo", width=10, height=8, units="mm"),
                           candidates=[self.layout])

    def post(self, raw=None):
        return self.client.post("/api/demo", headers=self.headers,
                                data=json.dumps(self.design) if raw is None else raw,
                                content_type="application/json")

    def test_rotated_overlap_and_touch(self):
        self.part["rotation"] = 90
        other = dict(self.part, id="U2", x=2, y=3)
        self.layout["components"].append(other)
        self.assertEqual(self.post().json["candidates"][0]["overlaps"], [])
        other["x"] = 1.999
        self.assertEqual(self.post().json["candidates"][0]["overlaps"], [["U1", "U2"]])
        other["y"] = 5
        self.assertIn("outside", self.post().json["error"])

    def test_ranking(self):
        self.layout["violations"].append(dict(type="spacing", severity="error", message="Check"))
        self.design["candidates"].extend([
            dict(self.layout, id="B", violations=[], routingCompletion=99),
            dict(self.layout, id="C", violations=[], routingCompletion=99, viaCount=1),
        ])
        result = self.post().json["candidates"]
        self.assertEqual([c["id"] for c in result], ["C", "B", "A"])

    def test_bad_data(self):
        for raw in [b"{", b"null", b"NaN", b'{"board":1,"board":2}', b"\xff", b"[" * 2000]:
            self.assertEqual(self.post(raw).status_code, 400)
        for key, value in [("width", 0), ("x", True), ("y", -1), ("rotation", 45),
                           ("x", "3"), ("id", ""), ("type", []), ("height", 0.0001)]:
            with self.subTest(key=key, value=value):
                self.layout["components"] = [dict(self.part, **{key: value})]
                self.assertEqual(self.post().status_code, 400)
        self.layout["components"] = [self.part, self.part]
        self.assertIn("duplicates", self.post().json["error"])
        self.design["candidates"] = []
        self.assertEqual(self.post().status_code, 400)

    def test_traces(self):
        self.layout["traces"] = [dict(net="GND", layer="bottom", points=[[0, 0], [10, 8]])]
        self.assertEqual(self.post().status_code, 200)
        self.layout["traces"][0]["points"][1][0] = 11
        self.assertIn("points[1][0]", self.post().json["error"])

    def test_two_sided_layout_and_pad_owners(self):
        self.layout["components"].append(dict(self.part, id="R1", side="bottom"))
        self.layout["routingCompletion"] = None
        trace = dict(net="A", layer="bottom", points=[[1, 1], [8, 5]], owners=["R1", None])
        self.layout["traces"] = [trace]
        self.assertEqual(self.post().json["candidates"][0]["overlaps"], [])
        for invalid in [["R1"], ["X", None], [None, "R1"], [[], None], None]:
            trace["owners"] = invalid
            self.assertEqual(self.post().status_code, 400)
        trace["owners"] = ["R1", None]
        self.part["side"] = "unknown"
        self.assertEqual(self.post().status_code, 400)

    def test_guards(self):
        self.assertEqual(self.post(b" " * (1024 * 1024 + 1)).status_code, 413)
        self.headers["Origin"] = "https://untrusted.invalid"
        self.assertEqual(self.post().status_code, 403)
        self.headers = {}
        self.assertEqual(self.post().status_code, 403)

    def test_file(self):
        response = self.client.post("/api/demo", headers=self.headers, data={
            "file": (io.BytesIO(json.dumps(self.design).encode()), "demo.json")
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
