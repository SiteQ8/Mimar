"""Parse the small language a person uses to describe a system.

The language is line based and reads close to plain notes. It exists so that a
threat model is a short text file anyone can write and review, with no tool and
no dependency. Each line is one of a handful of statements.

  zone internet trust=0
  zone dmz trust=3 label="Public facing"
  entity user in internet label="Customer"
  process web in dmz
  store db in data sensitive label="Customer records"
  flow user -> web proto=HTTPS encrypted authenticated label="Sign in"
  flow web -> db proto=SQL encrypted

Anything after a hash is a comment, unless the hash is inside a label. A line
starting with name= sets the model name. A word that is not known is named in the
problems of the model and not skipped, because "sensitve" in silence hides the
weakness of the store it stands on.
"""
from __future__ import annotations

import re
from typing import List

from .model import Model


_YES, _NO = ("yes", "true", "on", "1"), ("no", "false", "off", "0")
_WORDS = {
    "zone": {"trust": "text", "label": "text"},
    "element": {"sensitive": "flag", "label": "text"},
    "flow": {"proto": "text", "encrypted": "flag", "authenticated": "flag", "label": "text"},
}


def _statement(raw: str, at: str) -> str:
    """A line without its comment. The curly quotes that a phone types and single
    ones are read as the straight ones."""
    out, quote = "", ""
    for ch in raw:
        kind = ("straight" if ch == '"' else "curly" if "\u201c" <= ch <= "\u201f" else
                "single" if ch == "'" and (quote == "single" or not out or re.search(r"[\s=]$", out)) else "")
        if ch == "#" and not quote:
            break
        if kind and not quote:
            quote = kind
            out += '"'
        elif kind and kind == quote:
            quote = ""
            out += '"'
        else:
            out += ch
    if quote:
        raise ValueError(at + ": a quote is not closed")
    return out.strip()


def _tokens(line: str) -> List[str]:
    return [re.sub(r'"([^"]*)"', r"\1", tok) for tok in re.findall(r'(?:"[^"]*"|[^\s"])+', line)]


def parse(text: str) -> Model:
    model = Model()
    for lineno, raw in enumerate(text.splitlines(), 1):
        at = "line " + str(lineno)
        line = _statement(raw, at)
        if not line:
            continue
        tokens = _tokens(line)
        head = tokens[0].lower()

        if head == "name" and "=" in line:
            model.name = line.split("=", 1)[1].strip().strip('"')
            continue
        if head.startswith("name="):
            model.name = line.split("=", 1)[1].strip().strip('"')
            continue

        if head == "zone":
            _parse_zone(model, tokens, at)
        elif head in ("entity", "process", "store"):
            _parse_element(model, head, tokens, at)
        elif head == "flow":
            _parse_flow(model, tokens, at)
        else:
            raise ValueError(at + ": unknown statement '" + tokens[0] + "'")
    return model


def _opts(tokens: List[str], words: dict, at: str, notes: List[str]) -> dict:
    """Turn key=value tokens and bare flags into a dict, and note what is not known."""
    out = {}
    for tok in tokens:
        key, eq, value = tok.partition("=")
        key, said = key.lower(), value.lower()
        kind = words.get(key)
        if not kind:
            notes.append(at + " says '" + tok + "', which is not a word of the language, so it was left out")
        elif kind == "text" and not eq:
            notes.append(at + " says '" + tok + "' without a value, so it was left out")
        elif kind == "text":
            out[key] = value
        elif not eq or said in _YES:
            out[key] = True
        elif said in _NO:
            out[key] = False
        else:
            notes.append(at + " says '" + tok + "', which is neither yes nor no, so it was left out")
    return out


def _parse_zone(model: Model, tokens: List[str], at: str) -> None:
    if len(tokens) < 2:
        raise ValueError(at + ": zone needs a name")
    opts = _opts(tokens[2:], _WORDS["zone"], at, model.notes)
    trust = opts.get("trust") or "0"
    if not re.fullmatch(r"-?[0-9]+", trust):
        raise ValueError(at + ": trust needs a whole number, not '" + trust + "'")
    model.add_zone(tokens[1], int(trust), opts.get("label", ""))


def _parse_element(model: Model, kind: str, tokens: List[str], at: str) -> None:
    if len(tokens) < 4 or tokens[2].lower() != "in":
        raise ValueError(at + ": expected '" + kind + " <id> in <zone>'")
    opts = _opts(tokens[4:], _WORDS["element"], at, model.notes)
    model.add_element(tokens[1], kind, tokens[3], opts.get("sensitive", False), opts.get("label", ""))


def _parse_flow(model: Model, tokens: List[str], at: str) -> None:
    # flow <src> -> <dst> [opts]
    if "->" not in tokens:
        raise ValueError(at + ": a flow needs 'src -> dst'")
    arrow = tokens.index("->")
    if arrow < 2 or arrow + 1 >= len(tokens):
        raise ValueError(at + ": a flow needs 'src -> dst'")
    opts = _opts(tokens[arrow + 2:], _WORDS["flow"], at, model.notes)
    model.add_flow(tokens[arrow - 1], tokens[arrow + 1], opts.get("proto", ""), opts.get("encrypted", False),
                   opts.get("authenticated", False), opts.get("label", ""))
