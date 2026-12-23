/* Mimar in the browser. The parser, the STRIDE part and the weakness checks follow the Python package line for line,
   so a model gets the same score in both. The drawing is made here, from the same model. */
(function () {
  "use strict";
  var VERSION = "0.1.0";
  function esc(s) { return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }

  /* ---------- parser ---------- */
  // A line without its comment. A hash inside a label belongs to the label, and the curly quotes that a phone types and
  // single ones are read as the straight ones.
  function statement(line, at) {
    var out = "", open = "";
    for (var i = 0; i < line.length; i++) {
      var ch = line[i], kind = ch === '"' ? "straight" : /[\u201c-\u201f]/.test(ch) ? "curly" : ch === "'" && (open === "single" || !out || /[\s=]$/.test(out)) ? "single" : "";
      if (ch === "#" && !open) break;
      if (kind && !open) { open = kind; out += '"'; }
      else if (kind && kind === open) { open = ""; out += '"'; }
      else out += ch;
    }
    if (open) throw new Error(at + ": a quote is not closed");
    return out.trim();
  }
  function tokenize(line) {
    var out = [], i = 0, n = line.length;
    while (i < n) {
      while (i < n && /\s/.test(line[i])) i++;
      if (i >= n) break;
      var tok = "";
      while (i < n && !/\s/.test(line[i])) {
        if (line[i] === '"') { i++; while (i < n && line[i] !== '"') { tok += line[i]; i++; } i++; }
        else { tok += line[i]; i++; }
      }
      out.push(tok);
    }
    return out;
  }
  var YES = ["yes", "true", "on", "1"], NO = ["no", "false", "off", "0"];
  var WORDS = { zone: { trust: "text", label: "text" }, element: { sensitive: "flag", label: "text" }, flow: { proto: "text", encrypted: "flag", authenticated: "flag", label: "text" } };
  // key=value words and bare flags. A word that is not known is named and not skipped, because "sensitve" in silence hides
  // the weakness of the store it stands on.
  function opts(tokens, words, at, notes) {
    var o = {};
    tokens.forEach(function (tok) {
      var eq = tok.indexOf("="), key = (eq < 0 ? tok : tok.slice(0, eq)).toLowerCase(), value = eq < 0 ? "" : tok.slice(eq + 1);
      var kind = Object.prototype.hasOwnProperty.call(words, key) ? words[key] : "", said = value.toLowerCase();
      if (!kind) notes.push(at + " says '" + tok + "', which is not a word of the language, so it was left out");
      else if (kind === "text" && eq < 0) notes.push(at + " says '" + tok + "' without a value, so it was left out");
      else if (kind === "text") o[key] = value;
      else if (eq < 0 || YES.indexOf(said) >= 0) o[key] = true;
      else if (NO.indexOf(said) >= 0) o[key] = false;
      else notes.push(at + " says '" + tok + "', which is neither yes nor no, so it was left out");
    });
    return o;
  }
  function parseModel(text) {
    var model = { name: "system", zones: Object.create(null), zoneOrder: [], elements: Object.create(null), elemOrder: [], flows: [], notes: [] };
    var lines = text.split("\n");
    for (var ln = 0; ln < lines.length; ln++) {
      var at = "line " + (ln + 1), line = statement(lines[ln], at);
      if (!line) continue;
      var tokens = tokenize(line);
      var head = tokens[0].toLowerCase();
      if (head === "name" && line.indexOf("=") >= 0) { model.name = line.split("=").slice(1).join("=").trim().replace(/^"|"$/g, ""); continue; }
      if (head.indexOf("name=") === 0) { model.name = line.split("=").slice(1).join("=").trim().replace(/^"|"$/g, ""); continue; }
      if (head === "zone") {
        if (tokens.length < 2) throw new Error(at + ": zone needs a name");
        var o = opts(tokens.slice(2), WORDS.zone, at, model.notes);
        if (o.trust && !/^-?\d+$/.test(o.trust)) throw new Error(at + ": trust needs a whole number, not '" + o.trust + "'");
        var zid = tokens[1];
        if (!model.zones[zid]) model.zoneOrder.push(zid);
        model.zones[zid] = { id: zid, trust: parseInt(o.trust || 0, 10), label: o.label || "" };
      } else if (head === "entity" || head === "process" || head === "store") {
        if (tokens.length < 4 || tokens[2].toLowerCase() !== "in") throw new Error(at + ": expected '" + head + " <id> in <zone>'");
        var oo = opts(tokens.slice(4), WORDS.element, at, model.notes);
        var eid = tokens[1];
        if (!model.elements[eid]) model.elemOrder.push(eid);
        model.elements[eid] = { id: eid, kind: head, zone: tokens[3], sensitive: !!oo.sensitive, label: oo.label || "" };
      } else if (head === "flow") {
        var ai = tokens.indexOf("->");
        if (ai < 0) throw new Error(at + ": a flow needs 'src -> dst'");
        if (ai < 2 || ai + 1 >= tokens.length) throw new Error(at + ": a flow needs 'src -> dst'");
        var fo = opts(tokens.slice(ai + 2), WORDS.flow, at, model.notes);
        model.flows.push({ src: tokens[ai - 1], dst: tokens[ai + 1], protocol: fo.proto || "", encrypted: !!fo.encrypted, authenticated: !!fo.authenticated, label: fo.label || "" });
      } else {
        throw new Error(at + ": unknown statement '" + tokens[0] + "'");
      }
    }
    return model;
  }
  function elName(e) { return e.label || e.id; }
  function zoName(z) { return z.label || z.id; }
  function flName(f) { return f.label || (f.src + " to " + f.dst); }
  function zoneOf(model, id) { var e = model.elements[id]; return e ? model.zones[e.zone] : null; }

  /* ---------- STRIDE ---------- */
  var CATEGORIES = {
    S: ["Spoofing", "an attacker pretends to be someone or something they are not"],
    T: ["Tampering", "data or code is changed without authorization"],
    R: ["Repudiation", "an action is taken that cannot later be proven or traced"],
    I: ["Information disclosure", "data is exposed to someone who should not see it"],
    D: ["Denial of service", "the component is overwhelmed or made unavailable"],
    E: ["Elevation of privilege", "an attacker gains rights they should not have"]
  };
  var APPLIES = { entity: ["S", "R"], process: ["S", "T", "R", "I", "D", "E"], store: ["T", "R", "I", "D"], flow: ["T", "I", "D"] };
  var KIND_WORD = { entity: "external entity", process: "process", store: "data store", flow: "data flow" };
  var MIT = {
    "entity|S": "Authenticate the entity strongly, with multi-factor authentication where it matters.",
    "entity|R": "Log the entity's actions to a tamper-evident audit trail.",
    "process|S": "Require an authenticated identity from callers, and verify it on every request.",
    "process|T": "Validate all input and protect code and configuration integrity.",
    "process|R": "Write signed, time-stamped logs that the process itself cannot quietly alter.",
    "process|I": "Enforce least privilege and return only the data a caller is entitled to.",
    "process|D": "Add rate limiting, timeouts, and resource quotas.",
    "process|E": "Separate privileges, drop them early, and check authorization on every action.",
    "store|T": "Restrict write access and use integrity checks on stored data.",
    "store|R": "Log access to the store and keep those logs outside the store.",
    "store|I": "Encrypt data at rest and enforce access control on every read.",
    "store|D": "Provision for load, back up, and isolate the store from untrusted traffic.",
    "flow|T": "Protect the integrity of the flow, for example with TLS, so it cannot be altered in transit.",
    "flow|I": "Encrypt the flow so its contents cannot be read in transit.",
    "flow|D": "Guard the endpoints with rate limiting and fail closed under overload."
  };
  function threat(kind, cat, tid, tname) {
    var full = CATEGORIES[cat][0], meaning = CATEGORIES[cat][1];
    return { id: cat + ":" + tid, category: cat, category_name: full, target: tid, target_name: tname, target_kind: kind,
      description: "The " + KIND_WORD[kind] + " " + tname + " is exposed to " + full.toLowerCase() + ", where " + meaning + ".",
      mitigation: MIT[kind + "|" + cat] };
  }
  function threatsFor(model) {
    var out = [];
    model.elemOrder.forEach(function (id) {
      var e = model.elements[id];
      APPLIES[e.kind].forEach(function (c) { out.push(threat(e.kind, c, e.id, elName(e))); });
    });
    model.flows.forEach(function (f, i) {
      APPLIES.flow.forEach(function (c) { out.push(threat("flow", c, "flow" + (i + 1), flName(f))); });
    });
    return out;
  }
  function strideCounts(threats) {
    var c = { S: 0, T: 0, R: 0, I: 0, D: 0, E: 0 };
    threats.forEach(function (t) { c[t.category]++; });
    return c;
  }

  /* ---------- weaknesses ---------- */
  var UNTRUSTED_MAX = 1;
  var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  function finding(id, sev, title, why, control, involved) { return { id: id, severity: sev, title: title, why: why, control: control, involved: involved }; }
  function findWeaknesses(model) {
    var f = [], zones = model.zones, els = model.elements;
    function zt(zid) { var z = zones[zid]; return z ? z.trust : 0; }
    var tvals = model.zoneOrder.map(function (z) { return zones[z].trust; });
    var highest = tvals.length ? Math.max.apply(null, tvals) : 0;

    model.flows.forEach(function (fl, i) {
      var a = els[fl.src], b = els[fl.dst];
      if (!a || !b) return;
      var crosses = a.zone !== b.zone, st = zt(a.zone), dt = zt(b.zone), pair = [fl.src, fl.dst];
      if (b.kind === "store" && b.sensitive && st <= UNTRUSTED_MAX && st < dt)
        f.push(finding("exposed-sensitive-store-" + (i + 1), "critical", "Sensitive data store reachable from an untrusted zone",
          "The store " + elName(b) + " holds sensitive data, yet " + elName(a) + " in an untrusted zone can reach it directly. One compromised entry point then reaches the data.",
          "Place the store behind an application tier that mediates every access, and never expose it to the untrusted zone.", pair));
      if (a.kind === "store" && a.sensitive && dt <= UNTRUSTED_MAX && st > dt)
        f.push(finding("sensitive-store-outbound-" + (i + 1), "high", "Sensitive data store sends straight to an untrusted zone",
          "The store " + elName(a) + " holds sensitive data and sends it straight to " + elName(b) + " in an untrusted zone, with nothing in between to decide what may leave.",
          "Let a process read the store and send out only what the receiver needs, and log what leaves.", pair));
      if (a.kind === "entity" && b.kind === "store")
        f.push(finding("entity-to-store-" + (i + 1), "high", "External entity has direct data store access",
          "The external entity " + elName(a) + " connects straight to the data store " + elName(b) + ", with no application logic in between to check what it is allowed to do.",
          "Route the entity through a process that enforces authorization, and remove the direct path to the store.", pair));
      if (highest > 0 && dt === highest && st <= UNTRUSTED_MAX && crosses)
        f.push(finding("untrusted-to-crown-" + (i + 1), "high", "The most trusted zone is reachable from an untrusted zone",
          elName(a) + " sits in an untrusted zone but reaches " + elName(b) + " in the most trusted zone. A management or core plane should never be one hop from hostile ground.",
          "Separate the trusted zone with a gateway and a jump host, and deny direct access from low-trust zones.", pair));
      if (crosses && !fl.encrypted)
        f.push(finding("cleartext-crossing-" + (i + 1), "high", "Cleartext flow crosses a trust boundary",
          "The flow " + flName(fl) + " moves between zones without encryption, so anyone on the path between them can read or change it.",
          "Encrypt the flow end to end, for example with TLS, wherever it leaves a zone.", pair));
      if (crosses && dt > st && !fl.authenticated)
        f.push(finding("unauth-inbound-" + (i + 1), "medium", "Unauthenticated flow enters a more trusted zone",
          "The flow " + flName(fl) + " enters a more trusted zone without authenticating the caller, so the zone trusts a request it has not verified.",
          "Require and verify authentication at the boundary before the request is accepted.", pair));
      if (!crosses && !fl.encrypted && ((b.kind === "store" && b.sensitive) || (a.kind === "store" && a.sensitive)))
        f.push(finding("sensitive-flow-cleartext-" + (i + 1), "medium", "Sensitive data flow is not encrypted",
          "The flow " + flName(fl) + " carries sensitive data in the clear. Even inside one zone, an attacker who gains a foothold can read it.",
          "Encrypt the flow so a foothold in the zone does not hand over the data.", pair));
    });

    model.elemOrder.forEach(function (id) {
      var e = els[id];
      if (e.kind === "store" && e.sensitive && zt(e.zone) <= UNTRUSTED_MAX)
        f.push(finding("sensitive-in-low-trust-" + e.id, "high", "Sensitive data store sits in a low-trust zone",
          "The store " + elName(e) + " holds sensitive data but lives in a low-trust zone, close to where attackers start.",
          "Move the store into a restricted zone with its own trust boundary and tight access control.", [e.id]));
    });

    var used = {}; model.elemOrder.forEach(function (id) { used[els[id].zone] = 1; });
    if (Object.keys(used).length === 1 && model.elemOrder.length >= 3) {
      var kinds = {}; model.elemOrder.forEach(function (id) { kinds[els[id].kind] = 1; });
      if (Object.keys(kinds).length >= 2)
        f.push(finding("flat-architecture", "medium", "Flat architecture with no trust segmentation",
          "Every component sits in a single zone, so there is no boundary to contain a breach. Once one part falls, the rest are equally exposed.",
          "Separate the system into zones by trust, for example a public tier, an application tier, and a restricted data tier.",
          model.elemOrder.slice().sort()));
    }

    model.elemOrder.forEach(function (id) {
      var e = els[id];
      if (e.kind === "store") {
        for (var j = 0; j < model.elemOrder.length; j++) {
          var other = els[model.elemOrder[j]];
          if (other.kind === "entity" && other.zone === e.zone) {
            f.push(finding("entity-store-same-zone-" + e.id, "medium", "External entity shares a zone with a data store",
              "The external entity " + elName(other) + " and the data store " + elName(e) + " are in the same zone, with no boundary between an outsider and the data.",
              "Put the store in its own restricted zone, separated from any zone an external entity lives in.", [other.id, e.id]));
            break;
          }
        }
      }
    });

    f.sort(function (a, b) {
      var av = a.severity in SEV_ORDER ? SEV_ORDER[a.severity] : 9;
      var bv = b.severity in SEV_ORDER ? SEV_ORDER[b.severity] : 9;
      return av - bv;
    });
    return f;
  }

  /* ---------- analyze ---------- */
  function validate(model) {
    var out = model.notes.slice();
    model.elemOrder.forEach(function (id) {
      var e = model.elements[id];
      if (!model.zones[e.zone]) out.push("component '" + e.id + "' is in unknown zone '" + e.zone + "'");
    });
    model.flows.forEach(function (f, i) {
      if (!model.elements[f.src]) out.push("flow " + (i + 1) + " starts at unknown component '" + f.src + "'");
      if (!model.elements[f.dst]) out.push("flow " + (i + 1) + " ends at unknown component '" + f.dst + "'");
    });
    return out;
  }
  var WEIGHT = { critical: 30, high: 15, medium: 7, low: 3, info: 0 };
  function grade(score) { return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F"; }
  function analyze(model) {
    var findings = findWeaknesses(model), threats = threatsFor(model);
    var score = 100; findings.forEach(function (f) { score -= (WEIGHT[f.severity] || 0); }); score = Math.max(0, score);
    var sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach(function (f) { sev[f.severity]++; });
    var kinds = { entity: 0, process: 0, store: 0 };
    model.elemOrder.forEach(function (id) { kinds[model.elements[id].kind]++; });
    return { name: model.name, problems: validate(model), weaknesses: findings, threats: threats, stride_counts: strideCounts(threats),
      summary: { zones: model.zoneOrder.length, elements: model.elemOrder.length, flows: model.flows.length,
        entities: kinds.entity, processes: kinds.process, stores: kinds.store,
        threats: threats.length, weaknesses: findings.length, severity: sev, score: score, grade: grade(score) } };
  }

  /* ---------- diagram ---------- */
  var HEAD = 34, FOOT = 16, GAP = 28, PAD = 14;

  // how serious a flow is: the worst of the findings that name it
  function levels(model, findings) {
    return model.flows.map(function (f, i) {
      var worst = 9;
      findings.forEach(function (w) {
        if (w.involved.length === 2 && w.involved[0] === f.src && w.involved[1] === f.dst && w.id.split("-").pop() === String(i + 1)) worst = Math.min(worst, SEV_ORDER[w.severity]);
      });
      return worst <= SEV_ORDER.high ? "bad" : worst === SEV_ORDER.medium ? "mid" : "";
    });
  }

  // Zones are bands, the least trusted at the top. A flow that passes through a zone gets a lane of its own there, so
  // its line does not run behind a box.
  function layout(model, room) {
    var used = {}; model.elemOrder.forEach(function (id) { used[model.elements[id].zone] = 1; });
    var zones = model.zoneOrder.filter(function (z) { return used[z]; }).map(function (z) { return model.zones[z]; })
      .sort(function (a, b) { return a.trust - b.trust; });
    var narrow = room < 560, wide = 136, lane = narrow ? 12 : 26, apart = narrow ? 10 : 22;
    var band = {}, bands = zones.map(function (z, i) { band[z.id] = i; return []; }), box = {}, lines = [];
    model.elemOrder.forEach(function (id) {
      var e = model.elements[id]; if (!(e.zone in band)) return;
      box[id] = { e: e, band: band[e.zone], w: 0, near: [], ends: { top: [], bottom: [] } };
      bands[box[id].band].push(box[id]);
    });
    model.flows.forEach(function (f, i) {
      var a = box[f.src], b = box[f.dst]; if (!a || !b || a === b) return;
      var way = b.band > a.band ? 1 : -1, stops = [a];
      if (a.band !== b.band) for (var k = a.band + way; k !== b.band; k += way) { var l = { band: k, w: lane, near: [] }; bands[k].push(l); stops.push(l); }
      stops.push(b);
      for (var j = 1; j < stops.length; j++) { stops[j - 1].near.push(stops[j]); stops[j].near.push(stops[j - 1]); }
      lines.push({ i: i, a: a, b: b, stops: stops, way: a.band === b.band ? 0 : way });
    });

    // the boxes of a zone are as wide as the zone allows, so a crowded one does not cut the names of the others; past
    // that the sheet scrolls
    var widths = bands.map(function (row) {
      var boxes = row.filter(function (n) { return n.e; }).length;
      return Math.max(92, Math.floor(Math.min(wide, (room - 2 * (PAD + 14) - (row.length - boxes) * lane - (row.length - 1) * apart) / boxes)));
    });
    var BOX = 58;
    Object.keys(box).forEach(function (id) {
      var n = box[id]; n.w = widths[n.band]; n.name = twoLines(elName(n.e), n.w - (n.e.kind === "entity" ? 26 : 14));
      if (n.name.length > 1) BOX = 76;
    });
    function need(row) { return row.reduce(function (w, n) { return w + n.w; }, 0) + apart * Math.max(0, row.length - 1); }
    var W = Math.max(room, Math.max.apply(null, bands.map(need).concat(0)) + 2 * (PAD + 14));
    // the order stays, the boxes do not touch, and each one stands as near as it can to the place it wants
    function settle(row) {
      var off = [0], blocks = [], i;
      for (i = 1; i < row.length; i++) off[i] = off[i - 1] + row[i - 1].w / 2 + row[i].w / 2 + apart;
      row.forEach(function (n, i) {
        var b = { sum: n.want - off[i], n: 1 }; blocks.push(b);
        while (blocks.length > 1 && blocks[blocks.length - 2].sum / blocks[blocks.length - 2].n > b.sum / b.n) { var p = blocks.splice(blocks.length - 2, 1)[0]; b.sum += p.sum; b.n += p.n; }
      });
      var lo = PAD + 14 + row[0].w / 2, hi = W - PAD - 14 - row[row.length - 1].w / 2 - off[row.length - 1]; i = 0;
      blocks.forEach(function (b) { for (var k = 0; k < b.n; k++, i++) row[i].x = Math.min(hi, Math.max(lo, b.sum / b.n)) + off[i]; });
    }
    bands.forEach(function (row) { row.forEach(function (n, i) { n.want = W / 2 + (i - (row.length - 1) / 2) * (n.w + apart); }); settle(row); });
    for (var r = 0; r < 28; r++) {
      for (var q = 0; q < bands.length; q++) {
        var row = bands[r % 2 ? bands.length - 1 - q : q];
        row.forEach(function (n) { n.want = n.near.length ? n.near.reduce(function (s, m) { return s + m.x; }, 0) / n.near.length : n.x; });
        if (r < 14) row.sort(function (a, b) { return a.want - b.want; });
        settle(row);
      }
    }
    // the drawing as a whole stands in the middle of the sheet
    var left = Infinity, right = -Infinity;
    bands.forEach(function (row) { row.forEach(function (n) { left = Math.min(left, n.x - n.w / 2); right = Math.max(right, n.x + n.w / 2); }); });
    bands.forEach(function (row, k) { row.forEach(function (n, i) { n.at = i; n.x += (W - left - right) / 2; n.y = PAD + k * (HEAD + BOX + FOOT + GAP) + HEAD; }); });
    return { zones: zones, bands: bands, lines: lines, W: W, H: 2 * PAD + bands.length * (HEAD + BOX + FOOT + GAP) - GAP, box: BOX, narrow: narrow };
  }

  var pen = document.createElement("canvas").getContext("2d");
  function fit(text, room) {
    pen.font = "700 13.5px Fustat, system-ui, sans-serif";
    if (pen.measureText(text).width <= room) return text;
    while (text.length > 2 && pen.measureText(text + "\u2026").width > room) text = text.slice(0, -1);
    return text.trim() + "\u2026";
  }
  // a long name takes two lines, broken where the longer line is shortest. When even that is too long the first line
  // takes the words that fit, and only the second one is cut.
  function twoLines(text, room) {
    if (fit(text, room) === text || text.indexOf(" ") < 0) return [fit(text, room)];
    var words = text.split(" "), best = null;
    for (var i = 1; i < words.length; i++) {
      var two = [words.slice(0, i).join(" "), words.slice(i).join(" ")], w = Math.max(pen.measureText(two[0]).width, pen.measureText(two[1]).width);
      if (!best || w < best.w) best = { w: w, two: two };
    }
    if (best.w > room) {
      var n = words.length - 1; while (n > 1 && pen.measureText(words.slice(0, n).join(" ")).width > room) n--;
      best.two = [words.slice(0, n).join(" "), words.slice(n).join(" ")];
    }
    return best.two.map(function (t) { return fit(t, room); });
  }
  function n1(v) { return Math.round(v * 10) / 10; }

  function drawDiagram(model, findings, room) {
    var L = layout(model, room), BOX = L.box, state = levels(model, findings), s = [];
    if (!L.zones.length) return '<p class="empty">Nothing to draw yet. Add a zone and a component in it.</p>';
    s.push('<svg width="' + n1(L.W) + '" height="' + L.H + '" viewBox="0 0 ' + n1(L.W) + ' ' + L.H + '" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="' +
      esc(model.name + ": " + L.zones.length + " zones, " + model.elemOrder.length + " components, " + model.flows.length + " flows") + '"><defs>');
    ["", "mid", "bad"].forEach(function (k) {
      s.push('<marker id="tip' + k + '" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="10" refX="10" refY="5" orient="auto"><path class="tip ' + k + '" d="M0 0L11 5L0 10Z"/></marker>');
    });
    s.push("</defs>");
    L.zones.forEach(function (z, k) {
      var y = PAD + k * (HEAD + BOX + FOOT + GAP);
      s.push('<rect class="zone" x="' + PAD + '" y="' + y + '" width="' + n1(L.W - 2 * PAD) + '" height="' + (HEAD + BOX + FOOT) + '" rx="4"/>');
    });

    // the lines that share a side of a box leave it side by side, in the order of where they go
    L.lines.forEach(function (l) {
      if (!l.way) return;
      var down = l.way > 0;
      l.from = { x: l.stops[1].x }; l.to = { x: l.stops[l.stops.length - 2].x };
      l.a.ends[down ? "bottom" : "top"].push(l.from); l.b.ends[down ? "top" : "bottom"].push(l.to);
    });
    L.bands.forEach(function (row) {
      row.forEach(function (n) {
        if (!n.e) return;
        ["top", "bottom"].forEach(function (side) {
          var e = n.ends[side].sort(function (a, b) { return a.x - b.x; }), step = Math.min(22, (n.w - 36) / Math.max(1, e.length - 1));
          e.forEach(function (p, i) { p.x = n.x + (i - (e.length - 1) / 2) * step; });
        });
      });
    });
    function bend(x1, y1, x2, y2) { var m = n1((y1 + y2) / 2); return "C" + n1(x1) + " " + m + " " + n1(x2) + " " + m + " " + n1(x2) + " " + n1(y2); }
    L.lines.forEach(function (l) {
      var f = model.flows[l.i], k = state[l.i], d, x, y;
      if (l.way) {
        var down = l.way > 0; x = l.from.x; y = down ? l.a.y + BOX : l.a.y; d = "M" + n1(x) + " " + n1(y);
        l.stops.slice(1, -1).forEach(function (n) { var i = down ? n.y : n.y + BOX, o = down ? n.y + BOX : n.y; d += bend(x, y, n.x, i) + "L" + n1(n.x) + " " + n1(o); x = n.x; y = o; });
        d += bend(x, y, l.to.x, down ? l.b.y : l.b.y + BOX);
      } else {
        var right = l.b.x > l.a.x, twin = L.lines.some(function (o) { return o.a === l.b && o.b === l.a; }) ? (right ? -9 : 9) : 0;
        y = l.a.y + BOX / 2 + twin;
        if (Math.abs(l.a.at - l.b.at) === 1) d = "M" + n1(l.a.x + (right ? 1 : -1) * l.a.w / 2) + " " + n1(y) + "H" + n1(l.b.x - (right ? 1 : -1) * l.b.w / 2);
        else d = "M" + n1(l.a.x) + " " + l.a.y + "C" + n1(l.a.x) + " " + (l.a.y - 28) + " " + n1(l.b.x) + " " + (l.b.y - 28) + " " + n1(l.b.x) + " " + l.b.y;
      }
      s.push('<path class="fl ' + k + (f.encrypted ? "" : " open") + '" d="' + d + '" marker-end="url(#tip' + k + ')"><title>' +
        esc(flName(f) + ": " + [f.protocol, f.encrypted ? "encrypted" : "not encrypted", f.authenticated ? "authenticated" : "not authenticated"].filter(Boolean).join(", ")) + "</title></path>");
    });

    L.zones.forEach(function (z, k) {
      var y = PAD + k * (HEAD + BOX + FOOT + GAP) + 22;
      s.push('<text class="zone-name" x="' + (PAD + 14) + '" y="' + y + '">' + esc(fit(zoName(z), L.W - 140)) + '</text><text class="zone-trust" x="' + n1(L.W - PAD - 14) + '" y="' + y + '" text-anchor="end">trust ' + z.trust + "</text>");
    });
    L.bands.forEach(function (row) {
      row.forEach(function (n) {
        if (!n.e) return;
        var e = n.e, x = n.x - n.w / 2, y = n.y, held = e.sensitive ? " held" : "", store = e.kind === "store";
        s.push("<g><title>" + esc(elName(e)) + "</title>");
        if (store) s.push('<path class="shape' + held + '" d="M' + n1(x) + " " + (y + 7) + "a" + n.w / 2 + " 7 0 0 1 " + n.w + " 0v" + (BOX - 14) + "a" + n.w / 2 + " 7 0 0 1 " + -n.w + ' 0Z"/><path class="lid" d="M' + n1(x) + " " + (y + 7) + "a" + n.w / 2 + " 7 0 0 0 " + n.w + ' 0"/>');
        else s.push('<rect class="shape" x="' + n1(x) + '" y="' + y + '" width="' + n.w + '" height="' + BOX + '" rx="' + (e.kind === "entity" ? BOX / 2 : 4) + '"/>');
        var first = BOX / 2 + (n.name.length > 1 ? -11 : -3) + (store ? 5 : 0);
        n.name.forEach(function (t, i) { s.push('<text class="name" x="' + n1(n.x) + '" y="' + (y + first + i * 16) + '" text-anchor="middle">' + esc(t) + "</text>"); });
        s.push('<text class="kind" x="' + n1(n.x) + '" y="' + (y + first + n.name.length * 16 + 1) + '" text-anchor="middle">' + (store && e.sensitive ? "sensitive store" : e.kind === "entity" ? (L.narrow ? "external" : "external entity") : KIND_WORD[e.kind]) + "</text></g>");
      });
    });
    s.push("</svg>");
    return s.join("");
  }

  /* ---------- app ---------- */
  var EXAMPLES = {
    shop: 'name=Online shop\n\nzone internet trust=0 label="Public internet"\nzone dmz trust=3 label="Public facing"\nzone app trust=6 label="Application"\nzone data trust=9 label="Restricted data"\n\nentity customer in internet label="Customer"\nentity admin in internet label="Administrator"\nprocess web in dmz label="Web frontend"\nprocess api in app label="Order API"\nstore orders in data sensitive label="Customer orders"\nstore cache in app label="Session cache"\n\nflow customer -> web proto=HTTPS encrypted authenticated label="Browse and buy"\nflow web -> api proto=HTTP label="Order requests"\nflow api -> orders proto=SQL encrypted label="Read and write orders"\nflow api -> cache proto=redis label="Session lookups"\nflow admin -> orders proto=SQL label="Direct admin queries"\n',
    hardened: 'name=Online shop, hardened\n\nzone internet trust=0 label="Public internet"\nzone dmz trust=3 label="Public facing"\nzone app trust=6 label="Application"\nzone data trust=9 label="Restricted data"\n\nentity customer in internet label="Customer"\nentity admin in internet label="Administrator"\nprocess web in dmz label="Web frontend"\nprocess api in app label="Order API"\nprocess adminportal in app label="Admin portal"\nstore orders in data sensitive label="Customer orders"\nstore cache in app label="Session cache"\n\nflow customer -> web proto=HTTPS encrypted authenticated label="Browse and buy"\nflow web -> api proto=HTTPS encrypted authenticated label="Order requests"\nflow api -> orders proto=SQL encrypted authenticated label="Read and write orders"\nflow api -> cache proto=redis encrypted label="Session lookups"\nflow admin -> adminportal proto=HTTPS encrypted authenticated label="Admin sign-in"\nflow adminportal -> orders proto=SQL encrypted authenticated label="Mediated admin queries"\n',
    flat: 'name=Flat design\n\nzone all trust=5 label="One big zone"\n\nentity user in all label="User"\nprocess app in all label="Monolith"\nstore db in all sensitive label="Everything"\n\nflow user -> app proto=HTTP label="Use the app"\nflow app -> db proto=SQL label="Store data"\n'
  };

  function byId(id) { return document.getElementById(id); }
  function cap(t) { return t.charAt(0).toUpperCase() + t.slice(1); }
  function many(n, one, more) { return n + " " + (n === 1 ? one : more || one + "s"); }
  var last = null, drawn = 0;

  function say(text) { var e = byId("err"); e.textContent = text; e.hidden = !text; }
  function draw() {
    if (!last) return;
    drawn = byId("sheet").clientWidth;
    byId("sheet").innerHTML = drawDiagram(last.model, last.r.weaknesses, drawn);
  }
  function render(model) {
    var r = analyze(model), s = r.summary; last = { model: model, r: r };
    byId("result").parentNode.classList.remove("stale");
    var lost = r.problems.some(function (p) { return p.indexOf("flow ") === 0; });
    say(r.problems.map(function (p) { return cap(p) + "."; }).join(" ") + (lost ? " A flow with an unknown end is left out of the checks." : ""));
    var mark = s.grade === "A" || s.grade === "B" ? "good" : s.grade === "C" ? "fair" : "poor";
    byId("score").innerHTML = !s.elements ? "" : '<span class="letter ' + mark + '"><span hidden>Grade </span>' + s.grade + '</span><span class="of">' + s.score + ' of 100</span><span class="counts">' +
      many(s.weaknesses, "weakness", "weaknesses") + ", " + many(s.threats, "threat") + ", " + many(s.elements, "component") + " in " + many(s.zones, "zone") + "</span>";
    draw();

    byId("weak").innerHTML = !s.elements ? '<p class="none">Nothing to check yet.</p>' : !r.weaknesses.length ? '<p class="none">None of the checks found a weakness in this design.</p>' :
      '<table class="found"><thead><tr><th scope="col">Severity</th><th scope="col">Weakness</th><th scope="col">Control</th></tr></thead><tbody>' +
      r.weaknesses.map(function (f) {
        return '<tr><td class="sev ' + f.severity + '">' + cap(f.severity) + '</td><td class="what"><strong>' + esc(f.title) + "</strong><p>" + esc(f.why) + "</p></td><td>" + esc(f.control) + "</td></tr>";
      }).join("") + "</tbody></table>";

    var was = document.querySelector("#stride details"), shown = was && was.open;
    byId("stride").innerHTML = '<table class="six"><thead><tr><th scope="col">Threat</th><th scope="col">What it means</th><th scope="col">Parts</th></tr></thead><tbody>' +
      Object.keys(CATEGORIES).map(function (c) { return '<tr><th scope="row">' + CATEGORIES[c][0] + "</th><td>" + cap(CATEGORIES[c][1]) + "</td><td>" + r.stride_counts[c] + "</td></tr>"; }).join("") + "</tbody></table>" +
      "<details" + (shown ? " open" : "") + "><summary>Show the full register, " + many(r.threats.length, "threat") + '</summary><table class="register"><thead><tr><th scope="col">Threat</th><th scope="col">Part</th><th scope="col">First mitigation</th></tr></thead><tbody>' +
      r.threats.map(function (t) { return "<tr><td>" + esc(t.category_name) + "</td><td>" + esc(t.target_name) + "</td><td>" + esc(t.mitigation) + "</td></tr>"; }).join("") + "</tbody></table></details>";
  }

  // while a line is half written the last drawing stays on the sheet, dimmed
  function run() {
    var text = byId("model").value;
    ["shop", "hardened", "flat"].forEach(function (k) { byId("ex-" + k).setAttribute("aria-pressed", String(text === EXAMPLES[k])); });
    try { render(parseModel(text)); }
    catch (e) { say(cap(e.message) + "."); byId("result").parentNode.classList.add("stale"); }
  }

  window.addEventListener("load", function () {
    var ta = byId("model"), wait;
    byId("ver").textContent = VERSION;
    ta.value = EXAMPLES.shop;
    ta.addEventListener("input", function () { clearTimeout(wait); wait = setTimeout(run, 250); });
    ["shop", "hardened", "flat"].forEach(function (k) { byId("ex-" + k).onclick = function () { ta.value = EXAMPLES[k]; ta.scrollTop = 0; run(); }; });
    window.addEventListener("resize", function () { if (byId("sheet").clientWidth !== drawn) draw(); });
    run();
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(draw);
  });
  window.__MIMAR__ = { parseModel: parseModel, analyze: analyze, threatsFor: threatsFor, findWeaknesses: findWeaknesses, EXAMPLES: EXAMPLES };
})();
