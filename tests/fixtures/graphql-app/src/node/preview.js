import { ApolloServer } from "@apollo/server";
import { validationRules } from "./limits.js";
import { resolvers } from "./schema.js";

export function createPreview(typeDefs) {
  return new ApolloServer({
    typeDefs,
    resolvers,
    allowBatchedHttpRequests: false,
    validationRules,
  });
}
