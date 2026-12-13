import { Permission, Role } from "appwrite";

export function profilePermissions(userId: string) {
  return [
    Permission.read(Role.user(userId)),
    Permission.write(Role.user(userId))
  ];
}
