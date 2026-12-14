const express = require("express");
const parcels = require("./parcels");
const customers = require("./customers");

const app = express();
app.use(express.json());
app.get("/parcels", parcels.search);
app.get("/customers/:id", customers.byId);

app.listen(process.env.PORT || 3000);
