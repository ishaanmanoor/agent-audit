# depot

Parts depot: customers sign up, search parts and place orders. Suppliers send manifests and invoices as XML.
Staff issue refunds. Partners call `/partner/**` with a bearer token.

```sh
DATABASE_URL=... ISSUER_URI=... mvn spring-boot:run
```
