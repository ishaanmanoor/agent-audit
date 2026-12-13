import os
import re

LABELS = re.compile(r"\b(?:safe|vulnerable|planted|decoy)\b", re.IGNORECASE)
COMMENT_LINE = {
    ".php": re.compile(r"^\s*(?://|/\*|\*|#)"),
    ".rb": re.compile(r"^\s*#"),
}


def assert_fixture_unannotated(testcase, fixture):
    for root, dirs, files in os.walk(fixture):
        for name in dirs + files:
            testcase.assertIsNone(LABELS.search(name), name)
        for name in files:
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            testcase.assertIsNone(LABELS.search(content), path)
            comment = COMMENT_LINE.get(os.path.splitext(name)[1].lower())
            if comment:
                for number, line in enumerate(content.splitlines(), 1):
                    testcase.assertIsNone(comment.search(line), "%s:%d" % (path, number))
