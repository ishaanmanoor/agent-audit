import { GraphQLScalarType, Kind } from "graphql";
import { workspace } from "./resolvers/records.js";
import { project } from "./resolvers/projects.js";
import { searchProjects, createSnapshot } from "./resolvers/search.js";
import { archiveWorkspace } from "./resolvers/archive.js";
import { projectCount } from "./resolvers/catalog.js";
import { exportWorkspace } from "./resolvers/export.js";

const dateOnly = new GraphQLScalarType({
  name: "DateOnly",
  serialize(value) {
    return new Date(value).toISOString().slice(0, 10);
  },
  parseValue(value) {
    if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
      throw new TypeError("DateOnly must use YYYY-MM-DD");
    }
    return value;
  },
  parseLiteral(node) {
    if (node.kind !== Kind.STRING) throw new TypeError("DateOnly must be a string");
    return this.parseValue(node.value);
  },
});

export const resolvers = {
  DateOnly: dateOnly,
  Query: { workspace, project, searchProjects, projectCount },
  Mutation: { archiveWorkspace, exportWorkspace, createSnapshot },
  Workspace: {
    projects: (parent, _args, context) => context.db.project.findMany({
      where: { workspaceId: parent.id, tenantId: context.viewer.tenantId },
    }),
  },
};
