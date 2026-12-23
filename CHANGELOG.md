# Changelog

## Unreleased

- A sensitive store that sends straight to an untrusted zone is a high weakness. Such a design used to score 100 when the
  flow was encrypted and authenticated.
- `encrypted=no`, `authenticated=no` and `sensitive=no` are read as no. They used to count as yes, which hid a weakness or
  made one up.
- A word that Mimar does not know is named and no longer skipped in silence. `sensitve` on a store used to take its
  critical weakness off the list. `analyze` ends with status 1 when a part of the file could not be used.
- A hash inside a label belongs to the label. The page used to drop the rest of the line, and the command line refused it.
- Trust that is not a whole number is refused with its line. The page used to read `trust=high` as zero.
- Labels may stand in the curly quotes that a phone types, or in single quotes, on the page and on the command line alike.
- The page is white with one ink and one blue, and the tool begins in the first screen. The page that explains it draws the
  online shop with every weak flow as thick as the points it takes off, and again after three lines of its model changed.
- The page is laid out again around the drawing. A flow that passes through a zone
  has a lane of its own, so its line no longer runs across a box, and on a phone the
  boxes shrink to fit.
- The browser version names what is wrong in a model that points at an unknown zone
  or component, as the command line always did.
- The HTML report is lighter, prints well and can be read on a phone.
- All the reports list what the model names and does not define, and say that a flow with an unknown end is left out of the
  checks. The HTML and Markdown ones used to pass over it.
- One zone is counted as "1 zone", and what the reports called a component when it could be a flow is called a part.
- A few mitigations are worded better, the same in the package and on the page. A test now gives both the same models and
  compares the answers.
- `mimar serve` opens the pages in folders too.

## 0.1.0

First release.

- A line based language for describing a system as trust zones, components
  (external entities, processes, and data stores), and the data flows between
  them, with encryption and authentication flags and a sensitive marker.
- STRIDE threat enumeration for every component and flow, using the standard
  mapping, each threat carrying a concrete first mitigation.
- Architecture weakness checks that look at the shape of the design: a sensitive
  store reachable from an untrusted zone, an external entity wired straight to a
  store, the most trusted zone one hop from untrusted ground, cleartext crossing
  a trust boundary, an unauthenticated flow into a more trusted zone, a sensitive
  flow left unencrypted, a sensitive store in a low trust zone, a flat design with
  no segmentation, and an external entity sharing a zone with a store. Each names
  the parts involved and the control that fixes it.
- A score and an A to F grade for the whole design.
- Reports in text, JSON, markdown, and HTML.
- A command line: analyze, example, serve, version. A non zero exit on any
  critical or high weakness for use in a pipeline.
- A browser version that draws a live trust layered architecture diagram and runs
  the same analysis, verified to match the Python engine exactly. Nothing is
  uploaded.
- Two example models, one with weaknesses and a hardened variant that scores full
  marks. 23 tests.
