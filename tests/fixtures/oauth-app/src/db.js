const { createStore } = require("./store");

module.exports = {
  users: createStore("users"),
  partnerOrgs: createStore("partner_orgs"),
  orders: createStore("orders"),
};
