import { Permission, Role } from "appwrite";

export const invoicePermissions = [
  Permission.read(Role.user("account-id")),
  Permission.write(Role.any())
];
