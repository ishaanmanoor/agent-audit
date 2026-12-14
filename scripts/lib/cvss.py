"""CVSS v4.0 vector validation and base/threat/environmental scoring, standard library only.

The scoring follows FIRST's reference calculator (https://github.com/FIRSTdotorg/cvss-v4-calculator),
Copyright FIRST, Red Hat, and contributors, BSD-2-Clause: a lookup of the 270 MacroVector scores
plus interpolation by severity distance. The agent supplies a vector; the score is always computed
here, so a model never invents the number. Supplemental metrics (S, AU, R, V, RE, U) are accepted and
do not change the score. CVSS v3 is not supported.
"""
import math

# The MacroVector scores and the scoring algorithm below are derived from FIRST's CVSS v4.0 reference
# calculator, https://github.com/FIRSTdotorg/cvss-v4-calculator, under its BSD-2-Clause licence:
#
# Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
#    list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

PREFIX = "CVSS:4.0"
BASE = (("AV", "NALP"), ("AC", "LH"), ("AT", "NP"), ("PR", "NLH"), ("UI", "NPA"),
        ("VC", "HLN"), ("VI", "HLN"), ("VA", "HLN"), ("SC", "HLN"), ("SI", "HLN"), ("SA", "HLN"))
OPTIONAL = {
    "E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
    "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
    "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH", "U": None,
}
U_VALUES = ("X", "Clear", "Green", "Amber", "Red")
BANDS = ("low", "medium", "high", "critical")

# MacroVector (EQ1 EQ2 EQ3 EQ4 EQ5 EQ6) -> score of its most severe vector
LOOKUP = {
    "000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5,
    "000021": 9.2, "000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7,
    "000120": 9.1, "000121": 8.1, "000200": 9.3, "000201": 9, "000210": 8.9,
    "000211": 8, "000220": 8.1, "000221": 6.8, "001000": 9.8, "001001": 9.5,
    "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4, "001100": 9.3,
    "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
    "001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9,
    "001221": 4.8, "002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9,
    "002111": 6.9, "002121": 5, "002201": 6.9, "002211": 5.5, "002221": 2.7,
    "010000": 9.9, "010001": 9.7, "010010": 9.5, "010011": 9.2, "010020": 9.2,
    "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9, "010111": 8.3,
    "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
    "010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3,
    "011010": 9.2, "011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2,
    "011101": 8.2, "011110": 8, "011111": 7.2, "011120": 7, "011121": 5.9,
    "011200": 8.4, "011201": 7, "011210": 7.1, "011211": 5.2, "011220": 5,
    "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2, "012101": 7.1,
    "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
    "100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1,
    "100021": 8.1, "100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4,
    "100120": 7.7, "100121": 6.4, "100200": 8.7, "100201": 7.5, "100210": 7.4,
    "100211": 6.3, "100220": 6.3, "100221": 4.9, "101000": 9.4, "101001": 8.9,
    "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7, "101100": 8.6,
    "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
    "101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2,
    "101221": 2.5, "102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5,
    "102111": 5.8, "102121": 2.6, "102201": 5.3, "102211": 2.1, "102221": 1.3,
    "110000": 9.5, "110001": 9, "110010": 8.8, "110011": 7.6, "110020": 7.6,
    "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5, "110111": 6.2,
    "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
    "110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8,
    "111010": 7.6, "111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4,
    "111101": 5.9, "111110": 5.7, "111111": 5.7, "111120": 4.7, "111121": 2.3,
    "111200": 6.1, "111201": 5.2, "111210": 5.7, "111211": 2.9, "111220": 2.4,
    "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3, "112101": 5.8,
    "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
    "200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5,
    "200021": 5.8, "200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1,
    "200120": 5.6, "200121": 3.4, "200200": 7, "200201": 5.4, "200210": 5.2,
    "200211": 4, "200220": 4, "200221": 2.2, "201000": 8.5, "201001": 7.5,
    "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1, "201100": 7.2,
    "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
    "201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9,
    "201221": 0.8, "202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7,
    "202111": 2.1, "202121": 1.1, "202201": 2.4, "202211": 0.9, "202221": 0.4,
    "210000": 8.8, "210001": 7.5, "210010": 7.3, "210011": 5.3, "210020": 6,
    "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9, "210111": 4,
    "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
    "210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5,
    "211010": 5.8, "211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1,
    "211101": 5.1, "211110": 4.8, "211111": 1.8, "211120": 2, "211121": 0.9,
    "211200": 4.6, "211201": 1.8, "211210": 1.7, "211211": 0.7, "211220": 0.8,
    "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4, "212101": 2.4,
    "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

# severity distance of each metric value from the worst value (0.0)
LEVELS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3}, "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2}, "AC": {"L": 0.0, "H": 0.1}, "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2}, "VI": {"H": 0.0, "L": 0.1, "N": 0.2}, "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3}, "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2}, "IR": {"H": 0.0, "M": 0.1, "L": 0.2}, "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

# highest severity vectors of each EQ level (EQ3 and EQ6 are composed)
MAX_EQ1 = {0: ["AV:N/PR:N/UI:N"], 1: ["AV:A/PR:N/UI:N", "AV:N/PR:L/UI:N", "AV:N/PR:N/UI:P"],
           2: ["AV:P/PR:N/UI:N", "AV:A/PR:L/UI:P"]}
MAX_EQ2 = {0: ["AC:L/AT:N"], 1: ["AC:H/AT:N", "AC:L/AT:P"]}
MAX_EQ3EQ6 = {
    (0, 0): ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H"],
    (0, 1): ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M"],
    (1, 0): ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H"],
    (1, 1): ["VC:L/VI:H/VA:L/CR:H/IR:M/AR:H", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M",
             "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M"],
    (2, 1): ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H"],
}
MAX_EQ4 = {0: ["SC:H/SI:S/SA:S"], 1: ["SC:H/SI:H/SA:H"], 2: ["SC:L/SI:L/SA:L"]}
MAX_EQ5 = {0: ["E:A"], 1: ["E:P"], 2: ["E:U"]}

# depth of each MacroVector, in steps of 0.1 (the reference's maxSeverity)
DEPTH_EQ1 = {0: 1, 1: 4, 2: 5}
DEPTH_EQ2 = {0: 1, 1: 2}
DEPTH_EQ3EQ6 = {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10}
DEPTH_EQ4 = {0: 6, 1: 5, 2: 4}


def parse(vector):
    """'CVSS:4.0/AV:N/...' -> {metric: value}. Raises ValueError saying what is wrong."""
    if not isinstance(vector, str):
        raise ValueError("vector must be a string")
    parts = vector.strip().split("/")
    if parts[0] != PREFIX:
        raise ValueError("vector must start with %s (CVSS v4.0 only)" % PREFIX)
    pairs = []
    for part in parts[1:]:
        name, sep, value = part.partition(":")
        if not sep or not name or not value:
            raise ValueError("malformed metric %r" % part)
        pairs.append((name, value))
    for i, (name, _) in enumerate(BASE):
        if i >= len(pairs) or pairs[i][0] != name:
            raise ValueError("base metrics must come first, in order: %s" % ", ".join(n for n, _ in BASE))
    allowed = dict(BASE, **OPTIONAL)
    metrics = {}
    for name, value in pairs:
        if name not in allowed:
            raise ValueError("unknown metric %s" % name)
        if name in metrics:
            raise ValueError("metric %s given twice" % name)
        ok = value in U_VALUES if name == "U" else len(value) == 1 and value in allowed[name]
        if not ok:
            raise ValueError("%s:%s is not a valid value" % (name, value))
        metrics[name] = value
    return metrics


def _m(metrics, name):
    """Effective value: a modified metric overrides the base one; unset threat and requirements use the worst case."""
    value = metrics.get(name, "X")
    if name == "E":
        return "A" if value == "X" else value
    if name in ("CR", "IR", "AR"):
        return "H" if value == "X" else value
    modified = metrics.get("M" + name, "X")
    return value if modified == "X" else modified


def _macro_vector(metrics):
    def m(name):
        return _m(metrics, name)

    if m("AV") == "N" and m("PR") == "N" and m("UI") == "N":
        eq1 = 0
    elif (m("AV") == "N" or m("PR") == "N" or m("UI") == "N") and m("AV") != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if m("AC") == "L" and m("AT") == "N" else 1
    if m("VC") == "H" and m("VI") == "H":
        eq3 = 0
    elif "H" in (m("VC"), m("VI"), m("VA")):
        eq3 = 1
    else:
        eq3 = 2
    if "S" in (metrics.get("MSI", "X"), metrics.get("MSA", "X")):
        eq4 = 0
    elif "H" in (m("SC"), m("SI"), m("SA")):
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[m("E")]
    high = (m("CR") == "H" and m("VC") == "H") or (m("IR") == "H" and m("VI") == "H") or \
           (m("AR") == "H" and m("VA") == "H")
    return eq1, eq2, eq3, eq4, eq5, 0 if high else 1


def _lower(*eq):
    """Score of a neighbouring MacroVector, None when it does not exist."""
    return LOOKUP.get("".join(str(x) for x in eq))


def _distances(metrics, max_vector):
    """Per-metric severity distance from one highest-severity vector, or None if the vector is below it."""
    top = dict(p.split(":") for p in max_vector.split("/"))
    out = {}
    for name, levels in LEVELS.items():
        d = levels[_m(metrics, name)] - levels[top[name]]
        if d < 0:
            return None
        out[name] = d
    return out


def _first_distances(metrics, eq):
    """Distances from the first highest-severity vector of this MacroVector that the vector does not exceed."""
    eq1, eq2, eq3, eq4, eq5, eq6 = eq
    for a in MAX_EQ1[eq1]:
        for b in MAX_EQ2[eq2]:
            for c in MAX_EQ3EQ6[(eq3, eq6)]:
                for d in MAX_EQ4[eq4]:
                    for e in MAX_EQ5[eq5]:
                        dist = _distances(metrics, "/".join((a, b, c, d, e)))
                        if dist:
                            return dist
    raise ValueError("no highest-severity vector found")  # unreachable for a vector that parsed


def score(vector):
    """CVSS v4.0 score 0.0 to 10.0 for a valid vector (base, threat and environmental metrics as given)."""
    metrics = parse(vector) if isinstance(vector, str) else vector
    if all(_m(metrics, n) == "N" for n in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    eq = _macro_vector(metrics)
    eq1, eq2, eq3, eq4, eq5, eq6 = eq
    value = LOOKUP["".join(str(x) for x in eq)]

    if (eq3, eq6) == (0, 0):  # two ways down: take the higher score
        left, right = _lower(eq1, eq2, eq3, eq4, eq5, eq6 + 1), _lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        below_eq3eq6 = left if left > right else right
    elif (eq3, eq6) == (1, 0):
        below_eq3eq6 = _lower(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    else:  # 11 and 01 go to the next EQ3; 21 has nothing below
        below_eq3eq6 = _lower(eq1, eq2, eq3 + 1, eq4, eq5, eq6) if (eq3, eq6) != (2, 1) else None
    below = {
        "eq1": _lower(eq1 + 1, eq2, eq3, eq4, eq5, eq6), "eq2": _lower(eq1, eq2 + 1, eq3, eq4, eq5, eq6),
        "eq3eq6": below_eq3eq6, "eq4": _lower(eq1, eq2, eq3, eq4 + 1, eq5, eq6),
        "eq5": _lower(eq1, eq2, eq3, eq4, eq5 + 1, eq6),
    }

    dist = _first_distances(metrics, eq)
    step = 0.1
    current = {
        "eq1": dist["AV"] + dist["PR"] + dist["UI"],
        "eq2": dist["AC"] + dist["AT"],
        "eq3eq6": dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"],
        "eq4": dist["SC"] + dist["SI"] + dist["SA"],
    }
    depth = {"eq1": DEPTH_EQ1[eq1] * step, "eq2": DEPTH_EQ2[eq2] * step,
             "eq3eq6": DEPTH_EQ3EQ6[(eq3, eq6)] * step, "eq4": DEPTH_EQ4[eq4] * step}
    total, existing = 0.0, 0
    for name in ("eq1", "eq2", "eq3eq6", "eq4", "eq5"):
        if below[name] is None:
            continue
        existing += 1
        if name != "eq5":  # EQ5 (exploit maturity) has no severity distance, so it adds 0
            total += (value - below[name]) * (current[name] / depth[name])
    mean = total / existing if existing else 0
    value = min(10.0, max(0.0, value - mean))
    return math.floor(value * 10 + 0.5) / 10  # round half up, as the reference does


def rating(value):
    """Qualitative rating of a score: none, low, medium, high or critical."""
    if value == 0:
        return "none"
    return "low" if value < 4 else "medium" if value < 7 else "high" if value < 9 else "critical"


def band_gap(value, severity):
    """How many severity words apart a score's rating is from the finding's severity word (0 = agree)."""
    r = rating(value)
    return abs((BANDS.index(r) if r != "none" else -1) - BANDS.index(severity))


def problems(cvss):
    """Errors for a finding's `cvss` object; empty when its vector parses."""
    try:
        parse(cvss.get("vector"))
    except ValueError as exc:
        return ["$.cvss.vector: %s" % exc]
    return []
