export const collectionRules = {
  name: "customers",
  listRule: "@request.auth.id = owner",
  viewRule: "@request.auth.id = owner",
  createRule: "@request.auth.id = owner",
  updateRule: "@request.auth.id = owner",
  deleteRule: "@request.auth.id = owner"
};
