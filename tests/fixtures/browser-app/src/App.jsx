import React, { useEffect, useState } from "react";
import { api } from "./lib/api.js";
import CommentList from "./components/CommentList.jsx";
import ProfileBio from "./components/ProfileBio.jsx";
import ReleaseNotes from "./components/ReleaseNotes.jsx";

export default function App() {
  const [project, setProject] = useState(null);
  const [member, setMember] = useState(null);

  useEffect(() => {
    api("/projects/current").then(setProject);
    api("/members/me").then(setMember);
  }, []);

  if (!project || !member) return <p>Loading</p>;
  return (
    <main>
      <h1>{project.name}</h1>
      <ProfileBio member={member} />
      <CommentList comments={project.comments} />
      <ReleaseNotes />
    </main>
  );
}
