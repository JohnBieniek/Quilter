# PCB review demo

Open **Demo** or use `/#demo`. Choose a sample to validate and render it, then
open **Paste or edit JSON** to copy or change its source. You can also upload a file.
Select a layout to compare metrics, click a part or use the inspector, zoom to a
selected part and drag the background to pan. **↓ SVG** saves the entire board
with the current layers and highlighting.

- [Motor controller](motor.json) compares three layouts, including a collision and a rotated crystal.
- [Air sensor](sensor.json) is a compact clean design.
- [Power module](power.json) combines a reported warning with a computed overlap.

These are synthetic review examples. The drawing shows rectangular footprints
and trace centerlines. Routing percentage, via count and trace length are supplied
summary values. Only footprint intersections are computed. This is a visualization,
not a manufacturing file or electrical verification tool.

## API

Send UTF-8 JSON to `POST /api/demo` with `X-Quilter-Upload: 1` and
`Content-Type: application/json`, or one multipart file named `file` (1 MiB max).
Use the same origin. Success returns the design with candidates sorted as shown
in the UI, including computed `errors`, `overlaps` (ID pairs) and default rotations.
Edit the original input for resubmission. Invalid input returns an `error` message.

Use exactly the fields in the samples. Only rotation is optional. Use mm and
up to three decimal places. Board dimensions are 1–10,000 mm. Coordinates start
at the top left with Y increasing downward. A part's x and y locate its top left
after clockwise rotation by 0, 90, 180 or 270 degrees. Width and height describe
the unrotated part. Touching edges are allowed. IDs are unique within their lists.
Text fields accept 1–80 printable characters without leading or trailing spaces.

Use 1–12 candidates. Each permits 200 parts, 200 overlapping pairs, 100 reported
violations (error or warning) and 500 top or bottom traces with 2–1,000 points
each (20,000 points across the document). Routing is 0–100 percent. Via count
is an integer and both via count and trace length range from 0 to 1,000,000.

The reviewed frontend mount contains only the app source. Keep the three JSON
files identical to their copies under `frontend/src/pages/demo/examples/`.
