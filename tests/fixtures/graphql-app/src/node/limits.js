import { depthLimit } from "graphql-depth-limit";
import { GraphQLError } from "graphql";

export function aliasLimit(maxAliases) {
  return (context) => {
    let aliases = 0;
    return {
      Field(node) {
        if (node.alias && ++aliases > maxAliases) {
          context.reportError(new GraphQLError("Alias count exceeds the configured limit"));
        }
      },
    };
  };
}

export const validationRules = [depthLimit(8), aliasLimit(16)];
