import { ApolloServer } from "@apollo/server";
import { readFile } from "node:fs/promises";
import { depthLimit } from "graphql-depth-limit";
import { aliasLimit } from "./limits.js";
import { resolvers } from "./schema.js";

const typeDefs = await readFile(new URL("./schema.graphql", import.meta.url), "utf8");

export const server = new ApolloServer({
  typeDefs,
  resolvers,
  allowBatchedHttpRequests: true,
  validationRules: [depthLimit(Infinity), aliasLimit(Infinity)],
});
