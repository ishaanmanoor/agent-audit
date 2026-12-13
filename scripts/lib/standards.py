"""Map CWE ids to OWASP Top 10 2021, OWASP API Security Top 10 2023, OWASP Top 10 for LLM Applications 2025
and the CWE Top 25 (2025).

Labels only: the mapping never changes a finding's severity, confidence or rank.

Sources (fetched 2026-12-13):
- OWASP Top 10 2021, "List of Mapped CWEs" on each category page:
  https://github.com/OWASP/Top10/tree/master/2021/docs/en
- OWASP API Security Top 10 2023, CWE references on each category page (API6 lists none):
  https://github.com/OWASP/API-Security/tree/master/editions/2023/en
- OWASP Top 10 for LLM Applications 2025 publishes no CWE mapping. The two entries below are curated from
  the CWEs written for those weaknesses: CWE-1427 (LLM prompting) and CWE-1426 (generative AI output).
- CWE Top 25 Most Dangerous Software Weaknesses 2025, in rank order:
  https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html
"""
import re


OWASP_TOP10_2021 = {
    'A01:2021 Broken Access Control': (
        22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540,
        548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275,
    ),
    'A02:2021 Cryptographic Failures': (
        259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338,
        340, 347, 523, 720, 757, 759, 760, 780, 818, 916,
    ),
    'A03:2021 Injection': (
        20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138,
        184, 470, 471, 564, 610, 643, 644, 652, 917,
    ),
    'A04:2021 Insecure Design': (
        73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472,
        501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173,
    ),
    'A05:2021 Security Misconfiguration': (
        2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174,
    ),
    'A06:2021 Vulnerable and Outdated Components': (
        937, 1035, 1104,
    ),
    'A07:2021 Identification and Authentication Failures': (
        255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798,
        940, 1216,
    ),
    'A08:2021 Software and Data Integrity Failures': (
        345, 353, 426, 494, 502, 565, 784, 829, 830, 915,
    ),
    'A09:2021 Security Logging and Monitoring Failures': (
        117, 223, 532, 778,
    ),
    'A10:2021 Server-Side Request Forgery': (
        918,
    ),
}

OWASP_API_2023 = {
    'API1:2023 Broken Object Level Authorization': (
        285, 639,
    ),
    'API2:2023 Broken Authentication': (
        204, 307,
    ),
    'API3:2023 Broken Object Property Level Authorization': (
        213, 915,
    ),
    'API4:2023 Unrestricted Resource Consumption': (
        400, 770, 799,
    ),
    'API5:2023 Broken Function Level Authorization': (
        285,
    ),
    'API6:2023 Unrestricted Access to Sensitive Business Flows': (),
    'API7:2023 Server Side Request Forgery': (
        918,
    ),
    'API8:2023 Security Misconfiguration': (
        2, 16, 209, 319, 388, 444, 942,
    ),
    'API9:2023 Improper Inventory Management': (
        1059,
    ),
    'API10:2023 Unsafe Consumption of APIs': (
        20, 200, 319,
    ),
}

OWASP_LLM_2025 = {
    "LLM01:2025 Prompt Injection": (1427,),
    "LLM05:2025 Improper Output Handling": (1426,),
}

CWE_TOP25_2025 = (
    79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502, 122, 863, 20, 284, 200, 306, 918,
    77, 639, 770,
)

LISTS = (("owasp_top10", "OWASP Top 10 2021", OWASP_TOP10_2021),
         ("owasp_api", "OWASP API Top 10 2023", OWASP_API_2023),
         ("owasp_llm", "OWASP LLM Top 10 2025", OWASP_LLM_2025))


def _ids(cwes):
    out = []
    for c in cwes or []:
        m = re.match(r"^CWE-(\d+)$", str(c).strip(), re.I)
        if m and int(m.group(1)) not in out:
            out.append(int(m.group(1)))
    return out


def lookup(cwes):
    """Categories for a finding's CWE list: {key: [category, ...], "cwe_top25": ["CWE-79 (#1)", ...]}.

    Keys with no match are left out, so an empty dict means the CWEs map to none of the lists."""
    ids = _ids(cwes)
    out = {}
    for key, _title, table in LISTS:
        hits = [cat for cat, members in table.items() if any(i in members for i in ids)]
        if hits:
            out[key] = hits
    top = ["CWE-%d (#%d)" % (i, CWE_TOP25_2025.index(i) + 1) for i in ids if i in CWE_TOP25_2025]
    if top:
        out["cwe_top25"] = top
    return out


def short(category):
    """'A01:2021 Broken Access Control' -> 'A01:2021'."""
    return category.split(" ", 1)[0]


def tags(cwes):
    """SARIF tags, e.g. owasp-top10-2021/A01, owasp-api-2023/API8, owasp-llm-2025/LLM01, cwe-top25-2025."""
    found = lookup(cwes)
    out = []
    for key, prefix in (("owasp_top10", "owasp-top10-2021/"), ("owasp_api", "owasp-api-2023/"),
                        ("owasp_llm", "owasp-llm-2025/")):
        out += [prefix + short(c).split(":")[0] for c in found.get(key, [])]
    if found.get("cwe_top25"):
        out.append("cwe-top25-2025")
    return out
