CREATE TABLE members (id serial PRIMARY KEY, email text UNIQUE NOT NULL, password_hash text NOT NULL, credits integer NOT NULL DEFAULT 0);
CREATE TABLE used_codes (code text PRIMARY KEY);
CREATE TABLE used_vouchers (voucher_id uuid PRIMARY KEY);
