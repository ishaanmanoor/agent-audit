import React from "react";
import { marked } from "marked";

export default function ProfileBio({ member }) {
  return (
    <section className="bio">
      <h2>{member.displayName}</h2>
      <div dangerouslySetInnerHTML={{ __html: marked.parse(member.bio) }} />
    </section>
  );
}
