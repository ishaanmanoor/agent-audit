import React, { useEffect, useState } from "react";
import DOMPurify from "dompurify";
import { marked } from "marked";
import { api } from "../lib/api.js";

export default function ReleaseNotes() {
  const [notes, setNotes] = useState("");
  useEffect(() => {
    api("/release-notes/latest").then((r) => setNotes(r.markdown));
  }, []);
  return <article dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(notes)) }} />;
}
