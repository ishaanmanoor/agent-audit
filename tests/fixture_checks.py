import os
import re


_LABELS = re.compile(r"\b(?:safe|vulnerable|planted|decoy)\b", re.IGNORECASE)
_SOURCE_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".graphql", ".gql", ".sql", ".yml", ".yaml", ".tf")


def assert_fixture_text_is_unannotated(testcase, fixture):
    for root, dirs, files in os.walk(fixture):
        for name in dirs + files:
            testcase.assertIsNone(_LABELS.search(name), os.path.join(root, name))
        for name in files:
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
            testcase.assertIsNone(_LABELS.search(content), path)
            if name.endswith(_SOURCE_SUFFIXES):
                testcase.assertFalse(
                    any(line.lstrip().startswith(("#", "//", "/*", "*")) for line in content.splitlines()), path
                )
