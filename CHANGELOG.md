# Changelog

## Unreleased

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
