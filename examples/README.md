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

Use exactly the fields in the samples. See Real examples below for optional fields. Use mm and
up to three decimal places. Board dimensions are 1–10,000 mm. Coordinates start
at the top left with Y increasing downward. A part's x and y locate its top left
after clockwise rotation by 0, 90, 180 or 270 degrees. The optional rotation defaults to 0. Width and height describe
the unrotated part. Touching edges are allowed. IDs are unique within their lists.
Text fields accept 1–80 printable characters without leading or trailing spaces.

Use 1–12 candidates. Each permits 200 parts, 200 overlapping pairs, 100 reported
violations (error or warning) and 500 top or bottom traces with 2–1,000 points
each (20,000 points across the document). Routing is 0–100 percent. Via count
is an integer and both via count and trace length range from 0 to 1,000,000.

The reviewed frontend mount contains only the app source. Keep the three JSON
files identical to their copies under `frontend/src/pages/demo/examples/`.

## Real examples

Open **Real examples** at `/#real`. Each sample includes one source layout.
The tabs keep independent preview edits. Use Top and Bottom to isolate copper and
parts on a particular side. Placement optimization keeps the keyboard matrix,
mounting holes and P/J connectors in place. Manual moves remain available.

The [converted files](../frontend/src/pages/demo/real/) use the original KiCad
layouts and board extents in [PCBench](https://github.com/PCBench/PCBench/tree/dec3be75cbdef74787625f9043c7391cd473bb64/PCBs).
PCBench's [license](../frontend/src/pages/demo/real/LICENSE) accompanies the
samples. Its metadata lists no separate license for these individual boards.

| Sample | Original author | PCBench folder | Parts | Segments | Vias |
| --- | --- | --- | ---: | ---: | ---: |
| 4-port USB hub | ltomov | 4-port-usb-hub_4port-usb-hub | 48 | 521 | 24 |
| I²C servo controller | cherault | 16x12-bits-I2C_I2C_Servo | 55 | 372 | 18 |
| Solar charge controller | hwstar | 6volt-5W-solar-cc_6vleadacidsolar | 65 | 350 | 85 |
| 59% keyboard | regack | 59pct_keyboard | 194 | 1212 | 53 |

The conversion translates coordinates to the board's top left and rounds to
0.001 mm. Adjacent segments of the same net and layer form polylines that
break at vias and forks. Length sums the converted segments. Vias are counted.
Copper pours, physical trace widths, silkscreen and electrical rules are omitted.
Footprints approximate pad extents clipped to the board, with rectangular switch
outlines. The keyboard's angled IC is represented by an axis-aligned bounding
box and a decorative logo was excluded. References have been normalized and
mounting holes assigned H identifiers. Treat collisions as visual estimates.
The explanations describe inferred roles for these layouts.

A part's optional `side` is top or bottom. Overlap checks compare only parts on
the same side and assume top when omitted. A trace may supply `owners`, an array
parallel to its points with a component ID for a matching pad contact or null
for a free point. Contacts were inferred from net, copper layer and pad bounds.
Omit the array for the original geometric inference. Routing completion can be
null when unknown and ranks below measured percentages within each error group.
