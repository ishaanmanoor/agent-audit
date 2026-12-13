import { neon } from "@neondatabase/serverless";

export const sql = neon("postgresql://cedar_owner:example-password@ep-example.neon.tech/cedar?sslmode=require");
