#!/usr/bin/env python3
"""score.py TRUTH_JSONL MANIFEST_JSON [--out FILE]

Byte-exact scoring of recovered transcript records against the ground-truth transcript.

* exact (UTF-8)    : sha256(truth line bytes) == raw_sha256 of a complete hit found as UTF-8
* exact (UTF-16LE) : same text, found in UTF-16LE (compared after decoding; reported separately)
* fragment         : truth uuid matches a fragment hit's uuid, but no complete copy
* missed           : neither
* false positive   : complete hit (uuid present) whose uuid is not in the truth file and whose
                     sessionId matches the truth session (other sessions are reported separately)

Types: prompt (user, string content), tool_result (user with tool_result), reply (assistant with
text), tool_use (assistant with tool_use), other.
Only counts and uuids are printed - never record content.
"""
import argparse
import collections
import hashlib
import json


def rtype(o):
    t = o.get("type")
    c = (o.get("message") or {}).get("content")
    if t == "user":
        if isinstance(c, list) and any(isinstance(i, dict) and i.get("type") == "tool_result" for i in c):
            return "tool_result"
        return "prompt"
    if t == "assistant":
        if isinstance(c, list) and any(isinstance(i, dict) and i.get("type") == "tool_use" for i in c):
            return "tool_use"
        return "reply"
    return "other:" + str(t)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("truth")
    ap.add_argument("manifest")
    ap.add_argument("--out")
    ap.add_argument("--at", help="ISO UTC time of the dump: records with a later timestamp are excluded "
                    "from the denominator (records without timestamp are kept)")
    a = ap.parse_args()
    truth = []
    all_uuids = set()
    with open(a.truth, "rb") as f:
        for line in f:
            line = line.rstrip(b"\n")
            if not line.strip():
                continue
            o = json.loads(line)
            all_uuids.add(o.get("uuid"))
            ts = o.get("timestamp")
            if a.at and isinstance(ts, str) and ts > a.at:
                continue
            truth.append((hashlib.sha256(line).hexdigest(), o.get("uuid"), rtype(o), o.get("sessionId")))
    sessions = {t[3] for t in truth}
    man = json.load(open(a.manifest))
    exact8 = {h["raw_sha256"] for h in man["hits"] if h["complete"] and h["encoding"] == "utf-8"}
    exact16 = {h["raw_sha256"] for h in man["hits"] if h["complete"] and h["encoding"] != "utf-8"}
    frag_uuids = {h.get("uuid") for h in man["hits"] if not h["complete"] and h.get("uuid")}
    hit_uuids = {h.get("uuid") for h in man["hits"] if h["complete"] and h.get("uuid")}
    truth_uuids = {t[1] for t in truth}
    per = collections.defaultdict(collections.Counter)
    for sha, uuid, ty, _s in truth:
        if sha in exact8:
            k = "exact_utf8"
        elif sha in exact16:
            k = "exact_utf16"
        elif uuid in frag_uuids or uuid in hit_uuids:
            k = "fragment_or_variant"
        else:
            k = "missed"
        per[ty][k] += 1
        per[ty]["total"] += 1
        per["ALL"][k] += 1
        per["ALL"]["total"] += 1
    fp = sorted(u for u in hit_uuids if u not in all_uuids)
    res = {
        "truth_file_sha256": hashlib.sha256(open(a.truth, "rb").read()).hexdigest(),
        "manifest_sha256": hashlib.sha256(open(a.manifest, "rb").read()).hexdigest(),
        "at": a.at,
        "truth_sessions": sorted(s for s in sessions if s),
        "by_type": {k: dict(v) for k, v in sorted(per.items())},
        "uuids_not_in_truth": len(fp),
    }
    s = json.dumps(res, indent=1)
    print(s)
    if a.out:
        open(a.out, "w").write(s + "\n")


if __name__ == "__main__":
    main()
