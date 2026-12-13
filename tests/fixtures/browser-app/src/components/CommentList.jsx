import React from "react";

export default function CommentList({ comments }) {
  return (
    <ul className="comments">
      {comments.map((c) => (
        <li key={c.id}>
          <a href={c.author.website}>{c.author.name}</a>
          <p>{c.body}</p>
        </li>
      ))}
    </ul>
  );
}
